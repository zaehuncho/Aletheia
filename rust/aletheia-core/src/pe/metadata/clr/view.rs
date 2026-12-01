//! File-backed row and heap access for the managed analysis passes.
#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "Managed analysis passes consume typed metadata rows"
    )
)]

use super::tables::Tables;
use super::{ClrMetadata, MAX_LABEL, MAX_METADATA_BYTES, MAX_STREAMS, Region, Span, label};
use crate::managed::signature::TokenNamer;
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt::Write;
use std::sync::OnceLock;

const TABLE_COUNT: usize = 0x2d;
const MAX_HEAP_ITEM: usize = 64 * 1024;
const RESERVED: usize = usize::MAX;
const MAX_NAMING_DEPTH: usize = 32;
const MAX_NESTED_ROWS: usize = 65_536;
const MAX_QUALIFIED_NAME: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ViewError {
    MetadataBounds,
    StreamBounds,
    AmbiguousStreams,
    DeltaMetadata,
    MissingTables,
    InvalidTables(&'static str),
    InvalidRow { table: usize, rid: u32 },
    InvalidCodedIndex { kind: CodedIndex, value: u32 },
    MissingHeap(&'static str),
    InvalidHeapOffset { heap: &'static str, offset: u32 },
    HeapItemLimit { heap: &'static str, offset: u32 },
    InvalidUserString(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CodedIndex {
    ResolutionScope,
    TypeDefOrRef,
    MemberRefParent,
    HasConstant,
    HasCustomAttribute,
    CustomAttributeType,
    HasFieldMarshal,
    HasDeclSecurity,
    HasSemantics,
    MethodDefOrRef,
    MemberForwarded,
    Implementation,
    TypeOrMethodDef,
}

impl CodedIndex {
    fn layout(self) -> (u8, &'static [usize]) {
        match self {
            Self::ResolutionScope => (2, &[0, 26, 35, 1]),
            Self::TypeDefOrRef => (2, &[2, 1, 27]),
            Self::MemberRefParent => (3, &[2, 1, 26, 6, 27]),
            Self::HasConstant => (2, &[4, 8, 23]),
            Self::HasCustomAttribute => (
                5,
                &[
                    6, 4, 1, 2, 8, 9, 10, 0, 14, 23, 20, 17, 26, 27, 32, 35, 38, 39, 40, 42, 44, 43,
                ],
            ),
            Self::CustomAttributeType => (3, &[RESERVED, RESERVED, 6, 10]),
            Self::HasFieldMarshal => (1, &[4, 8]),
            Self::HasDeclSecurity => (2, &[2, 6, 32]),
            Self::HasSemantics => (1, &[20, 23]),
            Self::MethodDefOrRef => (1, &[6, 10]),
            Self::MemberForwarded => (1, &[4, 6]),
            Self::Implementation => (2, &[38, 35, 39]),
            Self::TypeOrMethodDef => (1, &[2, 6]),
        }
    }

    fn width(self, tables: &Tables<'_>) -> usize {
        let (bits, ids) = self.layout();
        let ids = if self == Self::CustomAttributeType {
            &ids[2..]
        } else {
            ids
        };
        tables.coded(bits, ids)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UserString {
    /// The compressed size prefix, UTF-16LE code units, and final flag byte.
    pub(crate) source: Span,
    pub(crate) text: String,
    pub(crate) special: bool,
}

pub(crate) struct MetadataView<'a> {
    tables: Tables<'a>,
    strings: Option<Region<'a>>,
    blobs: Option<Region<'a>>,
    user_strings: Option<Region<'a>>,
    enclosing: OnceLock<BTreeMap<u32, Option<u32>>>,
}

impl<'a> MetadataView<'a> {
    pub(crate) fn open(file: &'a [u8], metadata: &ClrMetadata) -> Result<Self, ViewError> {
        let source = metadata.source;
        let last_rva = source
            .size
            .checked_sub(1)
            .and_then(|size| u32::try_from(size).ok())
            .and_then(|offset| source.rva?.checked_add(offset));
        if last_rva.is_none()
            || source.size > MAX_METADATA_BYTES
            || metadata.streams.len() > MAX_STREAMS
        {
            return Err(ViewError::MetadataBounds);
        }
        let end = source
            .file_offset
            .checked_add(source.size)
            .ok_or(ViewError::MetadataBounds)?;
        let data = file
            .get(source.file_offset..end)
            .ok_or(ViewError::MetadataBounds)?;
        let region = Region { data, span: source };
        if region.part(0, metadata.root.size).map(|part| part.span) != Some(metadata.root) {
            return Err(ViewError::MetadataBounds);
        }

        let mut streams: Vec<(&str, Option<Region<'_>>)> =
            Vec::with_capacity(metadata.streams.len());
        for stream in &metadata.streams {
            if streams.iter().any(|(name, _)| *name == stream.name) {
                return Err(ViewError::AmbiguousStreams);
            }
            let item = match (stream.size, stream.source) {
                (0, None) => None,
                (size, Some(span)) if size as usize == span.size => {
                    let offset = span
                        .file_offset
                        .checked_sub(source.file_offset)
                        .filter(|offset| *offset >= metadata.root.size)
                        .ok_or(ViewError::StreamBounds)?;
                    let part = region
                        .part(offset, span.size)
                        .filter(|part| part.span == span)
                        .ok_or(ViewError::StreamBounds)?;
                    let end = offset + span.size;
                    if streams.iter().filter_map(|(_, other)| *other).any(|other| {
                        let start = other.span.file_offset - source.file_offset;
                        start < end && offset < start + other.span.size
                    }) {
                        return Err(ViewError::AmbiguousStreams);
                    }
                    Some(part)
                }
                _ => return Err(ViewError::StreamBounds),
            };
            streams.push((&stream.name, item));
        }
        if streams.iter().any(|(name, _)| *name == "#JTD") {
            return Err(ViewError::DeltaMetadata);
        }
        let stream = |name| {
            streams
                .iter()
                .find(|(key, _)| *key == name)
                .and_then(|(_, part)| *part)
        };
        let (table_stream, optimized) = match (stream("#~"), stream("#-")) {
            (Some(region), None) => (region, true),
            (None, Some(region)) => (region, false),
            (Some(_), Some(_)) => return Err(ViewError::AmbiguousStreams),
            (None, None) => return Err(ViewError::MissingTables),
        };
        Ok(Self {
            tables: Tables::read(table_stream, optimized).map_err(ViewError::InvalidTables)?,
            strings: stream("#Strings"),
            blobs: stream("#Blob"),
            user_strings: stream("#US"),
            enclosing: OnceLock::new(),
        })
    }

    pub(crate) fn row_count(&self, table: usize) -> Option<usize> {
        (table < TABLE_COUNT).then(|| self.tables.count(table))
    }

    pub(crate) fn row(&self, table: usize, rid: u32) -> Result<(Span, &'a [u8]), ViewError> {
        if table >= TABLE_COUNT {
            return Err(ViewError::InvalidRow { table, rid });
        }
        self.tables
            .row(table, rid as usize)
            .map(|row| (row.span, row.data))
            .ok_or(ViewError::InvalidRow { table, rid })
    }

    pub(crate) fn decode_coded_index(
        &self,
        kind: CodedIndex,
        value: u32,
    ) -> Result<Option<u32>, ViewError> {
        if value == 0 {
            return Ok(None);
        }
        let (bits, tables) = kind.layout();
        let rid = value >> bits;
        let tag = (value & ((1 << bits) - 1)) as usize;
        let table = tables.get(tag).copied().filter(|&table| table != RESERVED);
        match table {
            Some(table) if (1..=self.tables.count(table)).contains(&(rid as usize)) => {
                Ok(Some(((table as u32) << 24) | rid))
            }
            _ => Err(ViewError::InvalidCodedIndex { kind, value }),
        }
    }

    pub(crate) fn string(&self, offset: u32) -> Result<(Span, &'a str), ViewError> {
        let heap = self.strings.ok_or(ViewError::MissingHeap("#Strings"))?;
        let start = offset as usize;
        let invalid = ViewError::InvalidHeapOffset {
            heap: "#Strings",
            offset,
        };
        let tail = heap.data.get(start..).ok_or(invalid)?;
        let text = label(&tail[..tail.len().min(MAX_LABEL + 1)]).ok_or(invalid)?;
        let span = heap.part(start, text.len() + 1).ok_or(invalid)?.span;
        Ok((span, text))
    }

    /// Return the whole entry span and just the blob payload bytes.
    pub(crate) fn blob(&self, offset: u32) -> Result<(Span, &'a [u8]), ViewError> {
        length_prefixed(self.blobs, "#Blob", offset)
    }

    pub(crate) fn user_string(&self, offset: u32) -> Result<UserString, ViewError> {
        let (source, entry) = length_prefixed(self.user_strings, "#US", offset)?;
        let (&flag, bytes) = entry
            .split_last()
            .ok_or(ViewError::InvalidUserString(offset))?;
        let (code_units, tail) = bytes.as_chunks::<2>();
        if offset == 0 || flag > 1 || !tail.is_empty() {
            return Err(ViewError::InvalidUserString(offset));
        }
        let code_units = code_units.iter().copied().map(u16::from_le_bytes);
        let mut text = String::new();
        for decoded in char::decode_utf16(code_units) {
            match decoded {
                Ok(character) => text.push(character),
                Err(error) => write!(text, "\\u{:04X}", error.unpaired_surrogate())
                    .expect("String writes cannot fail"),
            }
        }
        Ok(UserString {
            source,
            text,
            special: flag != 0,
        })
    }

    fn enclosing_types(&self) -> &BTreeMap<u32, Option<u32>> {
        self.enclosing.get_or_init(|| {
            let mut result = BTreeMap::new();
            let rows = self.tables.count(41).min(MAX_NESTED_ROWS);
            let types = self.tables.count(2) as u32;
            for rid in 1..=rows as u32 {
                let Ok(row) = self.nested_class(rid) else {
                    continue;
                };
                if !(1..=types).contains(&row.nested) {
                    continue;
                }
                let enclosing = (1..=types)
                    .contains(&row.enclosing)
                    .then_some(row.enclosing);
                result
                    .entry(row.nested)
                    .and_modify(|parent| {
                        if *parent != enclosing {
                            *parent = None;
                        }
                    })
                    .or_insert(enclosing);
            }
            result
        })
    }

    fn type_name_parts(&self, token: u32) -> Option<(&'a str, &'a str, Option<u32>)> {
        let rid = token & 0x00ff_ffff;
        let (name, namespace, parent) = match token >> 24 {
            1 => {
                let row = self.type_ref(rid).ok()?;
                (
                    row.name,
                    row.namespace,
                    row.scope.filter(|scope| scope >> 24 == 1),
                )
            }
            2 => {
                let row = self.type_def(rid).ok()?;
                let parent = match self.enclosing_types().get(&rid) {
                    Some(Some(parent)) => Some(0x0200_0000 | *parent),
                    Some(None) => return None,
                    None if row.flags & 7 >= 2 => return None,
                    None => None,
                };
                (row.name, row.namespace, parent)
            }
            _ => return None,
        };
        let (_, name) = self.string(name).ok()?;
        if name.is_empty() {
            return None;
        }
        let namespace = if namespace == 0 {
            ""
        } else {
            self.string(namespace).ok()?.1
        };
        Some((name, namespace, parent))
    }
}

impl TokenNamer for MetadataView<'_> {
    fn type_name(&self, token: u32) -> Option<Cow<'_, str>> {
        let mut reversed = Vec::new();
        let mut cursor = token;
        for _ in 0..MAX_NAMING_DEPTH {
            let (name, namespace, parent) = self.type_name_parts(cursor)?;
            reversed.push(name);
            if let Some(parent) = parent {
                cursor = parent;
                continue;
            }
            if namespace.is_empty() && reversed.len() == 1 {
                return Some(Cow::Borrowed(name));
            }
            let mut result = String::new();
            if !namespace.is_empty() {
                result.push_str(namespace);
                result.push('.');
            }
            result.push_str(name);
            for inner in reversed.into_iter().rev().skip(1) {
                result.push('+');
                result.push_str(inner);
            }
            return (result.len() <= MAX_QUALIFIED_NAME).then_some(Cow::Owned(result));
        }
        None
    }
}

fn length_prefixed<'a>(
    heap: Option<Region<'a>>,
    name: &'static str,
    offset: u32,
) -> Result<(Span, &'a [u8]), ViewError> {
    let heap = heap.ok_or(ViewError::MissingHeap(name))?;
    let invalid = ViewError::InvalidHeapOffset { heap: name, offset };
    let bytes = heap.data.get(offset as usize..).ok_or(invalid)?;
    let (prefix, size) = match bytes {
        [first @ 0..=0x7f, ..] => (1, usize::from(*first)),
        [first @ 0x80..=0xbf, second, ..] => {
            (2, usize::from(u16::from_be_bytes([*first & 0x3f, *second])))
        }
        [first @ 0xc0..=0xdf, second, third, fourth, ..] => (
            4,
            u32::from_be_bytes([*first & 0x1f, *second, *third, *fourth]) as usize,
        ),
        _ => return Err(invalid),
    };
    if size > MAX_HEAP_ITEM {
        return Err(ViewError::HeapItemLimit { heap: name, offset });
    }
    let item = heap.part(offset as usize, prefix + size).ok_or(invalid)?;
    Ok((item.span, &item.data[prefix..]))
}

struct RowReader<'v, 'a> {
    view: &'v MetadataView<'a>,
    data: &'a [u8],
    cursor: usize,
    invalid: ViewError,
}

impl RowReader<'_, '_> {
    fn part<const N: usize>(&mut self) -> Result<[u8; N], ViewError> {
        let end = self.cursor + N;
        let bytes = self
            .data
            .get(self.cursor..end)
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or(self.invalid)?;
        self.cursor = end;
        Ok(bytes)
    }

    fn byte(&mut self) -> Result<u8, ViewError> {
        let [value] = self.part()?;
        Ok(value)
    }

    fn word(&mut self) -> Result<u16, ViewError> {
        Ok(u16::from_le_bytes(self.part()?))
    }

    fn dword(&mut self) -> Result<u32, ViewError> {
        Ok(u32::from_le_bytes(self.part()?))
    }

    fn index(&mut self, width: usize) -> Result<u32, ViewError> {
        if width == 4 {
            self.dword()
        } else {
            self.word().map(u32::from)
        }
    }

    fn table(&mut self, table: usize) -> Result<u32, ViewError> {
        self.index(self.view.tables.index_width(table))
    }

    fn list(&mut self, pointer: usize, table: usize) -> Result<u32, ViewError> {
        self.index(
            self.view
                .tables
                .index_width(pointer)
                .max(self.view.tables.index_width(table)),
        )
    }

    fn string(&mut self) -> Result<u32, ViewError> {
        self.index(self.view.tables.strings)
    }

    fn blob(&mut self) -> Result<u32, ViewError> {
        self.index(self.view.tables.blobs)
    }

    fn guid(&mut self) -> Result<u32, ViewError> {
        self.index(self.view.tables.guids)
    }

    fn coded(&mut self, kind: CodedIndex) -> Result<Option<u32>, ViewError> {
        let raw = self.index(kind.width(&self.view.tables))?;
        self.view.decode_coded_index(kind, raw)
    }
}

// Keep the typed columns and their accessor in one place. Tables validates
// every row's width and backing before any field reads begin.
macro_rules! rows {
    ($($method:ident $kind:ident $id:literal {
        $($field:ident: $ty:ty = $reader:ident($($arg:expr),*)),+ $(,)?
    })+) => {
        $(
            #[derive(Debug, Clone, Copy, PartialEq, Eq)]
            pub(crate) struct $kind {
                pub(crate) source: Span,
                $(pub(crate) $field: $ty,)+
            }

            impl MetadataView<'_> {
                pub(crate) fn $method(&self, rid: u32) -> Result<$kind, ViewError> {
                    let (source, data) = self.row($id, rid)?;
                    let invalid = ViewError::InvalidRow { table: $id, rid };
                    let mut reader = RowReader { view: self, data, cursor: 0, invalid };
                    let row = $kind { source, $($field: reader.$reader($($arg),*)?,)+ };
                    (reader.cursor == data.len()).then_some(row).ok_or(invalid)
                }
            }
        )+
    };
}

use CodedIndex as C;

rows! {
    module Module 0 { generation: u16 = word(), name: u32 = string(), mvid: u32 = guid(), enc_id: u32 = guid(), enc_base_id: u32 = guid() }
    type_ref TypeRef 1 {
        scope: Option<u32> = coded(C::ResolutionScope), name: u32 = string(), namespace: u32 = string(),
    }
    type_def TypeDef 2 {
        flags: u32 = dword(), name: u32 = string(), namespace: u32 = string(),
        extends: Option<u32> = coded(C::TypeDefOrRef), first_field: u32 = list(3, 4), first_method: u32 = list(5, 6),
    }
    field_ptr FieldPtr 3 { field: u32 = table(4) }
    field Field 4 { flags: u16 = word(), name: u32 = string(), signature: u32 = blob() }
    method_ptr MethodPtr 5 { method: u32 = table(6) }
    method_def MethodDef 6 {
        rva: u32 = dword(), implementation_flags: u16 = word(), flags: u16 = word(),
        name: u32 = string(), signature: u32 = blob(), first_param: u32 = list(7, 8),
    }
    param_ptr ParamPtr 7 { param: u32 = table(8) }
    param Param 8 { flags: u16 = word(), sequence: u16 = word(), name: u32 = string() }
    interface_impl InterfaceImpl 9 { class: u32 = table(2), interface: Option<u32> = coded(C::TypeDefOrRef) }
    member_ref MemberRef 10 {
        parent: Option<u32> = coded(C::MemberRefParent), name: u32 = string(), signature: u32 = blob(),
    }
    constant Constant 11 {
        element_type: u8 = byte(), padding: u8 = byte(), parent: Option<u32> = coded(C::HasConstant), value: u32 = blob(),
    }
    custom_attribute CustomAttribute 12 {
        parent: Option<u32> = coded(C::HasCustomAttribute), constructor: Option<u32> = coded(C::CustomAttributeType), value: u32 = blob(),
    }
    field_marshal FieldMarshal 13 { parent: Option<u32> = coded(C::HasFieldMarshal), native_type: u32 = blob() }
    decl_security DeclSecurity 14 { action: u16 = word(), parent: Option<u32> = coded(C::HasDeclSecurity), permission_set: u32 = blob() }
    class_layout ClassLayout 15 { packing_size: u16 = word(), class_size: u32 = dword(), parent: u32 = table(2) }
    field_layout FieldLayout 16 { offset: u32 = dword(), field: u32 = table(4) }
    stand_alone_sig StandAloneSig 17 { signature: u32 = blob() }
    event_map EventMap 18 { parent: u32 = table(2), first_event: u32 = list(19, 20) }
    event_ptr EventPtr 19 { event: u32 = table(20) }
    event Event 20 { flags: u16 = word(), name: u32 = string(), event_type: Option<u32> = coded(C::TypeDefOrRef) }
    property_map PropertyMap 21 { parent: u32 = table(2), first_property: u32 = list(22, 23) }
    property_ptr PropertyPtr 22 { property: u32 = table(23) }
    property Property 23 { flags: u16 = word(), name: u32 = string(), signature: u32 = blob() }
    method_semantics MethodSemantics 24 { semantics: u16 = word(), method: u32 = table(6), association: Option<u32> = coded(C::HasSemantics) }
    method_impl MethodImpl 25 {
        class: u32 = table(2), body: Option<u32> = coded(C::MethodDefOrRef), declaration: Option<u32> = coded(C::MethodDefOrRef),
    }
    module_ref ModuleRef 26 { name: u32 = string() }
    type_spec TypeSpec 27 { signature: u32 = blob() }
    impl_map ImplMap 28 { flags: u16 = word(), member: Option<u32> = coded(C::MemberForwarded), name: u32 = string(), module: u32 = table(26) }
    field_rva FieldRva 29 { rva: u32 = dword(), field: u32 = table(4) }
    enc_log EncLog 30 { token: u32 = dword(), function: u32 = dword() }
    enc_map EncMap 31 { token: u32 = dword() }
    assembly Assembly 32 {
        hash_algorithm: u32 = dword(), major: u16 = word(), minor: u16 = word(), build: u16 = word(), revision: u16 = word(),
        flags: u32 = dword(), public_key: u32 = blob(), name: u32 = string(), culture: u32 = string(),
    }
    assembly_processor AssemblyProcessor 33 { processor: u32 = dword() }
    assembly_os AssemblyOs 34 { platform: u32 = dword(), major: u32 = dword(), minor: u32 = dword() }
    assembly_ref AssemblyRef 35 {
        major: u16 = word(), minor: u16 = word(), build: u16 = word(), revision: u16 = word(), flags: u32 = dword(),
        public_key_or_token: u32 = blob(), name: u32 = string(), culture: u32 = string(), hash: u32 = blob(),
    }
    assembly_ref_processor AssemblyRefProcessor 36 { processor: u32 = dword(), assembly: u32 = table(35) }
    assembly_ref_os AssemblyRefOs 37 { platform: u32 = dword(), major: u32 = dword(), minor: u32 = dword(), assembly: u32 = table(35) }
    file File 38 { flags: u32 = dword(), name: u32 = string(), hash: u32 = blob() }
    exported_type ExportedType 39 {
        flags: u32 = dword(), type_def_id: u32 = dword(), name: u32 = string(), namespace: u32 = string(), implementation: Option<u32> = coded(C::Implementation),
    }
    manifest_resource ManifestResource 40 { offset: u32 = dword(), flags: u32 = dword(), name: u32 = string(), implementation: Option<u32> = coded(C::Implementation) }
    nested_class NestedClass 41 { nested: u32 = table(2), enclosing: u32 = table(2) }
    generic_param GenericParam 42 { number: u16 = word(), flags: u16 = word(), owner: Option<u32> = coded(C::TypeOrMethodDef), name: u32 = string() }
    method_spec MethodSpec 43 { method: Option<u32> = coded(C::MethodDefOrRef), instantiation: u32 = blob() }
    generic_param_constraint GenericParamConstraint 44 { owner: u32 = table(42), constraint: Option<u32> = coded(C::TypeDefOrRef) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pe::metadata as public_api;

    // (Fixed bytes, variable-width column count) when all heaps and tables
    // are narrow or all are wide. This fixture does not call Tables to build rows.
    const SHAPES: [(usize, usize); TABLE_COUNT] = [
        (2, 4),
        (0, 3),
        (4, 5),
        (0, 1),
        (2, 2),
        (0, 1),
        (8, 3),
        (0, 1),
        (4, 1),
        (0, 2),
        (0, 3),
        (2, 2),
        (0, 3),
        (0, 2),
        (2, 2),
        (6, 1),
        (4, 1),
        (0, 1),
        (0, 2),
        (0, 1),
        (2, 2),
        (0, 2),
        (0, 1),
        (2, 2),
        (2, 2),
        (0, 3),
        (0, 1),
        (0, 1),
        (2, 3),
        (4, 1),
        (8, 0),
        (4, 0),
        (16, 3),
        (4, 0),
        (12, 0),
        (12, 4),
        (4, 1),
        (12, 1),
        (4, 2),
        (8, 3),
        (8, 2),
        (0, 2),
        (4, 2),
        (0, 2),
        (0, 2),
    ];

    fn table_stream(width_flags: u8, tables: &[(usize, u32, usize)]) -> Vec<u8> {
        let mut bytes = vec![0; 24];
        bytes[4] = 2;
        bytes[6] = width_flags;
        let mut valid = 0u64;
        for &(id, count, _) in tables {
            valid |= 1 << id;
            bytes.extend(count.to_le_bytes());
        }
        bytes[8..16].copy_from_slice(&valid.to_le_bytes());
        let payload = tables
            .iter()
            .map(|&(_, count, size)| count as usize * size)
            .sum::<usize>();
        bytes.resize(bytes.len() + payload, 0);
        bytes
    }

    fn fixture(streams: &[(&str, &[u8])]) -> (Vec<u8>, ClrMetadata) {
        let mut metadata = vec![0; 28];
        metadata[..4].copy_from_slice(b"BSJB");
        metadata[12..16].copy_from_slice(&8u32.to_le_bytes());
        metadata[16..24].copy_from_slice(b"v4.0\0\0\0\0");
        metadata[26..28].copy_from_slice(&(streams.len() as u16).to_le_bytes());
        let mut headers = Vec::new();
        for &(name, bytes) in streams {
            headers.push(metadata.len());
            metadata.extend(0u32.to_le_bytes());
            metadata.extend((bytes.len() as u32).to_le_bytes());
            metadata.extend(name.as_bytes());
            metadata.push(0);
            metadata.resize(metadata.len().next_multiple_of(4), 0);
        }
        for ((_, bytes), start) in streams.iter().zip(headers) {
            let offset = metadata.len() as u32;
            metadata[start..start + 4].copy_from_slice(&offset.to_le_bytes());
            metadata.extend_from_slice(bytes);
        }
        let span = Span {
            rva: Some(0x5080),
            file_offset: 64,
            size: metadata.len(),
        };
        let report = super::super::root(Region {
            data: &metadata,
            span,
        })
        .unwrap();
        let mut file = vec![0; span.file_offset];
        file.append(&mut metadata);
        (file, report)
    }

    #[test]
    fn reads_all_table_rows_at_narrow_and_wide_index_sizes() {
        for (width, count, flags) in [(2, 1, 0), (4, 65_536, 7)] {
            let rows: Vec<_> = SHAPES
                .iter()
                .enumerate()
                .map(|(id, &(base, columns))| (id, count, base + width * columns))
                .collect();
            let mut stream = table_stream(flags, &rows);
            let row_start = 24 + rows.len() * 4;
            let offset = |id: usize| {
                row_start
                    + rows[..id]
                        .iter()
                        .map(|&(_, rows, size)| rows as usize * size)
                        .sum::<usize>()
            };
            let rid = count;
            let mut place = |table: usize, column: usize, value: u32| {
                let start = offset(table) + column;
                stream[start..start + width].copy_from_slice(&value.to_le_bytes()[..width]);
            };
            place(1, 0, (rid << 2) | 3); // TypeRef:ResolutionScope -> TypeRef
            place(1, width, if width == 4 { 0x10010 } else { 0x1010 });
            place(12, 0, (rid << 5) | 20); // HasCustomAttribute -> GenericParamConstraint
            place(12, width, (rid << 3) | 2); // CustomAttributeType -> MethodDef
            place(43, 0, (rid << 1) | 1); // MethodDefOrRef -> MemberRef
            place(43, width, if width == 4 { 0x10001 } else { 1 });
            let (file, metadata) = fixture(&[("#-", &stream)]);
            let view = public_api::MetadataView::open(&file, &metadata).unwrap();
            let table_span = metadata.streams[0].source.unwrap();
            let mut visited = 0;
            macro_rules! check_rows {
                ($($method:ident),+ $(,)?) => {$({
                    let start = offset(visited);
                    let expected = Span {
                        rva: Some(table_span.rva.unwrap() + start as u32),
                        file_offset: table_span.file_offset + start,
                        size: rows[visited].2,
                    };
                    assert_eq!(view.$method(1).unwrap().source, expected, "{}", stringify!($method));
                    assert_eq!(view.row(visited, 1).unwrap().0, expected);
                    assert_eq!(view.row_count(visited), Some(count as usize));
                    visited += 1;
                })+};
            }
            check_rows!(
                module,
                type_ref,
                type_def,
                field_ptr,
                field,
                method_ptr,
                method_def,
                param_ptr,
                param,
                interface_impl,
                member_ref,
                constant,
                custom_attribute,
                field_marshal,
                decl_security,
                class_layout,
                field_layout,
                stand_alone_sig,
                event_map,
                event_ptr,
                event,
                property_map,
                property_ptr,
                property,
                method_semantics,
                method_impl,
                module_ref,
                type_spec,
                impl_map,
                field_rva,
                enc_log,
                enc_map,
                assembly,
                assembly_processor,
                assembly_os,
                assembly_ref,
                assembly_ref_processor,
                assembly_ref_os,
                file,
                exported_type,
                manifest_resource,
                nested_class,
                generic_param,
                method_spec,
                generic_param_constraint,
            );
            assert_eq!(visited, TABLE_COUNT);
            assert_eq!(view.type_ref(1).unwrap().scope, Some(0x0100_0000 | rid));
            assert_eq!(
                view.type_ref(1).unwrap().name,
                if width == 4 { 0x10010 } else { 0x1010 }
            );
            assert_eq!(
                view.custom_attribute(1).unwrap().parent,
                Some(0x2c00_0000 | rid)
            );
            assert_eq!(
                view.custom_attribute(1).unwrap().constructor,
                Some(0x0600_0000 | rid)
            );
            assert_eq!(view.method_spec(1).unwrap().method, Some(0x0a00_0000 | rid));
            assert_eq!(
                view.method_spec(1).unwrap().instantiation,
                if width == 4 { 0x10001 } else { 1 }
            );
            assert_eq!(view.row_count(TABLE_COUNT), None);
            assert_eq!(
                view.row(TABLE_COUNT, 1),
                Err(ViewError::InvalidRow {
                    table: TABLE_COUNT,
                    rid: 1
                })
            );
            assert_eq!(
                view.row(0, 0),
                Err(ViewError::InvalidRow { table: 0, rid: 0 })
            );
        }
    }

    #[test]
    fn coded_indexes_check_width_thresholds_reserved_tags_and_rows() {
        let layouts = [
            (C::ResolutionScope, 2, 0, 0),
            (C::TypeDefOrRef, 2, 2, 0),
            (C::MemberRefParent, 3, 2, 0),
            (C::HasConstant, 2, 4, 0),
            (C::HasCustomAttribute, 5, 6, 0),
            (C::CustomAttributeType, 3, 6, 2),
            (C::HasFieldMarshal, 1, 4, 0),
            (C::HasDeclSecurity, 2, 2, 0),
            (C::HasSemantics, 1, 20, 0),
            (C::MethodDefOrRef, 1, 6, 0),
            (C::TypeOrMethodDef, 1, 2, 0),
            (C::MemberForwarded, 1, 4, 0),
            (C::Implementation, 2, 38, 0),
        ];
        for (kind, bits, table, tag) in layouts {
            let threshold = 1 << (16 - bits);
            for (count, width) in [(threshold - 1, 2), (threshold, 4)] {
                let bytes = table_stream(0, &[(table, count, 24)]);
                let (file, metadata) = fixture(&[("#~", &bytes)]);
                let view = MetadataView::open(&file, &metadata).unwrap();
                assert_eq!(kind.width(&view.tables), width);
                assert_eq!(view.decode_coded_index(kind, 0), Ok(None));
                let value = (count << bits) | tag;
                assert_eq!(
                    view.decode_coded_index(kind, value),
                    Ok(Some((table as u32) << 24 | count))
                );
                let missing = ((count + 1) << bits) | tag;
                assert_eq!(
                    view.decode_coded_index(kind, missing),
                    Err(ViewError::InvalidCodedIndex {
                        kind,
                        value: missing
                    })
                );
            }
        }
        let bytes = table_stream(0, &[(6, 1, 14)]);
        let (file, metadata) = fixture(&[("#~", &bytes)]);
        let view = MetadataView::open(&file, &metadata).unwrap();
        let kind: public_api::CodedIndex = C::CustomAttributeType;
        for value in [1, 8, 9, 12] {
            assert_eq!(
                view.decode_coded_index(kind, value),
                Err(public_api::ViewError::InvalidCodedIndex { kind, value })
            );
        }
    }

    #[test]
    fn heap_items_keep_entry_spans_and_escape_unpaired_surrogates() {
        let tables = table_stream(0, &[]);
        let mut blobs = vec![0, 2, 0xaa, 0xbb, 0x80, 0x80];
        blobs.resize(blobs.len() + 128, 0x55);
        let long_offset = blobs.len() as u32;
        blobs.extend([0xc0, 0x00, 0x40, 0x00]);
        blobs.resize(blobs.len() + 0x4000, 0x66);
        let bad_offset = blobs.len() as u32;
        blobs.extend([0xde, 0x00, 0x00, 0x00, 0xff, 0x80]);
        let user_strings = [
            0, 1, 0, 9, b'A', 0, 0, 0xd8, 0x3d, 0xd8, 0, 0xde, 1, 2, 0, 0, 1, 2,
        ];
        let (file, metadata) = fixture(&[
            ("#~", &tables),
            ("#Strings", b"\0Name\0"),
            ("#Blob", &blobs),
            ("#US", &user_strings),
        ]);
        let view = MetadataView::open(&file, &metadata).unwrap();
        let require_span = |stream: usize, offset: u32, size: usize, span: Span| {
            let stream = metadata.streams[stream].source.unwrap();
            assert_eq!(
                span,
                Span {
                    file_offset: stream.file_offset + offset as usize,
                    rva: Some(stream.rva.unwrap() + offset),
                    size
                }
            );
        };
        let (span, name) = view.string(1).unwrap();
        assert_eq!(name, "Name");
        require_span(1, 1, 5, span);
        for (offset, prefix, expected) in [
            (0, 1, vec![]),
            (1, 1, vec![0xaa, 0xbb]),
            (4, 2, vec![0x55; 128]),
            (long_offset, 4, vec![0x66; 0x4000]),
        ] {
            let (span, bytes) = view.blob(offset).unwrap();
            assert_eq!(bytes, expected);
            require_span(2, offset, prefix + bytes.len(), span);
        }
        assert_eq!(
            view.blob(bad_offset),
            Err(ViewError::HeapItemLimit {
                heap: "#Blob",
                offset: bad_offset
            })
        );
        assert_eq!(
            view.blob(bad_offset + 4),
            Err(ViewError::InvalidHeapOffset {
                heap: "#Blob",
                offset: bad_offset + 4
            })
        );
        assert_eq!(
            view.blob(bad_offset + 5),
            Err(ViewError::InvalidHeapOffset {
                heap: "#Blob",
                offset: bad_offset + 5
            })
        );
        let blank = view.user_string(1).unwrap();
        assert_eq!(blank.text, "");
        assert!(!blank.special);
        require_span(3, 1, 2, blank.source);
        let combined: public_api::UserString = view.user_string(3).unwrap();
        assert_eq!(combined.text, "A\\uD800😀");
        assert!(combined.special);
        require_span(3, 3, 10, combined.source);
        for offset in [0, 13, 16] {
            assert_eq!(
                view.user_string(offset),
                Err(ViewError::InvalidUserString(offset))
            );
        }
    }

    #[test]
    fn rejects_ambiguous_and_unbacked_streams() {
        let tables = table_stream(0, &[]);
        let (file, metadata) = fixture(&[("#~", &tables), ("#Blob", &[0])]);
        assert_eq!(
            MetadataView::open(&file, &metadata).unwrap().user_string(1),
            Err(ViewError::MissingHeap("#US"))
        );
        assert_eq!(
            MetadataView::open(&file[..file.len() - 1], &metadata).err(),
            Some(ViewError::MetadataBounds)
        );
        let mut malicious = metadata.clone();
        malicious.streams[1].source.as_mut().unwrap().rva = Some(0);
        assert_eq!(
            MetadataView::open(&file, &malicious).err(),
            Some(ViewError::StreamBounds)
        );
        let mut malicious = metadata.clone();
        malicious.streams[1].source = malicious.streams[0].source;
        malicious.streams[1].size = malicious.streams[0].size;
        assert_eq!(
            MetadataView::open(&file, &malicious).err(),
            Some(ViewError::AmbiguousStreams)
        );
        let mut malicious = metadata.clone();
        malicious.streams[1].name = "#~".into();
        assert_eq!(
            MetadataView::open(&file, &malicious).err(),
            Some(ViewError::AmbiguousStreams)
        );
        let version = fixture(&[("#~", &tables), ("#JTD", &[])]);
        assert_eq!(
            MetadataView::open(&version.0, &version.1).err(),
            Some(ViewError::DeltaMetadata)
        );
        let version = fixture(&[("#~", &tables), ("#-", &tables)]);
        assert_eq!(
            MetadataView::open(&version.0, &version.1).err(),
            Some(ViewError::AmbiguousStreams)
        );
        let version = fixture(&[("#~", &[])]);
        assert_eq!(
            MetadataView::open(&version.0, &version.1).err(),
            Some(ViewError::MissingTables)
        );
    }

    #[test]
    fn type_naming_declines_a_cycle_in_nested_reference_scopes() {
        let mut tables = table_stream(0, &[(1, 2, 6)]);
        tables[28..40].copy_from_slice(&[11, 0, 1, 0, 0, 0, 7, 0, 3, 0, 0, 0]);
        let (file, metadata) = fixture(&[("#~", &tables), ("#Strings", b"\0A\0B\0")]);
        let view = MetadataView::open(&file, &metadata).unwrap();
        assert_eq!(view.type_name(0x0100_0001), None);
        assert_eq!(view.type_name(0x0100_0002), None);
    }

    #[test]
    fn seeded_mutations_keep_recovered_spans_file_backed() {
        let tables = table_stream(0, &[(1, 1, 6), (12, 1, 6), (43, 1, 4)]);
        let (file, metadata) = fixture(&[
            ("#~", &tables),
            ("#Strings", b"\0Name\0"),
            ("#Blob", &[0, 2, 1, 2]),
            ("#US", &[0, 3, b'A', 0, 0]),
        ]);
        for variant in crate::test_mutations::byte_mutations(&file, 2048, 0x515f_1933_71a0_86c4) {
            if let Ok(view) = MetadataView::open(&variant, &metadata) {
                for table in 0..TABLE_COUNT {
                    if let Ok((span, bytes)) = view.row(table, 1) {
                        assert_eq!(
                            bytes,
                            &variant[span.file_offset..span.file_offset + span.size]
                        );
                    }
                }
                let _ = (
                    view.type_ref(1),
                    view.custom_attribute(1),
                    view.method_spec(1),
                    view.string(1),
                    view.blob(1),
                    view.user_string(1),
                );
            }
        }
    }
}
