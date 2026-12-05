//! Bounded subset of CodeView records used for compound procedure arguments.

use super::catalog::ProcedureType;
use super::{
    ArrayLayout, BaseClass, BitfieldLayout, CallValue, Constructor, EmbeddedStop, Enumeration,
    Enumerator, EnumeratorStatus, Field, IntroducedVirtualMethod, Layout, NestedType,
    ParameterLayout, VirtualMethodAbi, VtablePointer, display_name,
};
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::{ScalarWidth, Width};
use std::collections::{BTreeMap, BTreeSet};

const TPI_V80: u32 = 20040203;
const T_VOID: u32 = 0x0003;
const CV_FUNC_CONSTRUCTOR: u16 = 1 << 9;
const CV_FUNC_CONSTRUCTOR_VIRTUAL_BASES: u16 = CV_FUNC_CONSTRUCTOR | (1 << 10);
const LF_VTSHAPE: u16 = 0x000a;
const LF_MODIFIER: u16 = 0x1001;
const LF_POINTER: u16 = 0x1002;
const LF_PROCEDURE: u16 = 0x1008;
const LF_MFUNCTION: u16 = 0x1009;
const LF_ARGLIST: u16 = 0x1201;
const LF_FIELDLIST: u16 = 0x1203;
const LF_BITFIELD: u16 = 0x1205;
const LF_BCLASS: u16 = 0x1400;
const LF_VBCLASS: u16 = 0x1401;
const LF_IVBCLASS: u16 = 0x1402;
const LF_INDEX: u16 = 0x1404;
const LF_VFUNCTAB: u16 = 0x1409;
const LF_VFUNCOFF: u16 = 0x140c;
const LF_ENUMERATE: u16 = 0x1502;
const LF_ARRAY: u16 = 0x1503;
const LF_CLASS: u16 = 0x1504;
const LF_STRUCTURE: u16 = 0x1505;
const LF_UNION: u16 = 0x1506;
const LF_ENUM: u16 = 0x1507;
const LF_MEMBER: u16 = 0x150d;
const LF_STMEMBER: u16 = 0x150e;
const LF_METHOD: u16 = 0x150f;
const LF_NESTTYPE: u16 = 0x1510;
const LF_ONEMETHOD: u16 = 0x1511;
const LF_NESTTYPEEX: u16 = 0x1512;
const LF_STRUCTURE19: u16 = 0x1609;
pub(super) const MAX_TYPES: usize = 500_000;
const MAX_PARAMETERS: usize = 64;
const MAX_DIRECT_BASE_LAYOUTS: usize = 16;
const MAX_VIRTUAL_METHOD_ABIS: usize = 256;
const MAX_FIELDS: usize = 1024;
const MAX_FIELD_LISTS: usize = 32;
const MAX_MODIFIERS: usize = 8;
const MAX_ARRAY_DEPTH: usize = 8;
const MAX_ENUM_TYPES: usize = 128;
const MAX_ENUM_VALUES: usize = 64;
const MAX_EMBEDDED_DEPTH: usize = 6;
const MAX_EMBEDDED_MEMBERS: usize = 1024;

pub(super) struct ArgumentTypes {
    pub constructor: Option<Constructor>,
    pub destructor: bool,
    pub arguments: Vec<ParameterLayout>,
    pub direct_base_layouts: BTreeMap<u32, Layout>,
    pub virtual_method_abis: BTreeMap<(u32, u32), VirtualMethodAbi>,
    pub enumerations: Vec<Enumeration>,
    pub omitted_enumerations: Option<usize>,
    pub narrow_integer_result: Option<crate::ir::Width>,
    pub declared_signature: Option<crate::ir::types::solve::DeclaredSignature>,
}

pub(super) fn read_arguments_cancellable(
    bytes: &[u8],
    procedure: u32,
    procedure_name: Option<&[u8]>,
    cancel: Cancellation<'_>,
) -> Result<Option<ArgumentTypes>, Cancelled> {
    let Some(types) = Types::read(bytes, cancel)? else {
        return Ok(None);
    };
    let Some(mut signature) = Signature::read(&types, procedure) else {
        return Ok(None);
    };
    let mut imported = Vec::new();
    let mut constructor = None;
    let mut destructor = false;
    let mut declared_signature = (signature.abi_known && signature.member.is_none()).then(|| {
        crate::ir::types::solve::DeclaredSignature {
            parameters: Vec::with_capacity(signature.count),
            result: types.declared_value(signature.return_type),
        }
    });
    if let Some((class, this)) = signature.receiver {
        match (types.class(class), types.parameter(this)) {
            (Some((index, class)), Some((true, layout))) if index == layout.type_index => {
                if matches!(layout.kind, "class" | "struct") {
                    constructor = signature.constructor(&types, class.name, procedure_name);
                    destructor = signature.destructor(&types, class.name, procedure_name);
                }
                imported.push(ParameterLayout {
                    position: 0,
                    abi_position: (signature.abi_known || constructor.is_some()).then_some(1),
                    by_pointer: true,
                    declared_type_index: this,
                    layout,
                });
            }
            _ => signature.abi_known = false,
        }
    }
    for position in 1..=signature.count {
        cancel.check()?;
        // The count and exact record length were validated together above.
        let Some(index) = signature.arguments.u32() else {
            return Ok(None);
        };
        if let Some(declared) = &mut declared_signature {
            declared.parameters.push(types.declared_value(index));
        }
        if let Some((by_pointer, layout)) = types.parameter(index) {
            imported.push(ParameterLayout {
                position,
                abi_position: signature
                    .abi_known
                    .then_some(position + usize::from(signature.receiver.is_some())),
                by_pointer,
                declared_type_index: index,
                layout,
            });
        }
    }
    let mut indices = BTreeSet::new();
    let mut remaining = MAX_EMBEDDED_MEMBERS;
    for argument in &mut imported {
        types.expand_members(
            &mut argument.layout,
            &mut Vec::new(),
            &mut remaining,
            &mut indices,
            cancel,
        )?;
    }
    let mut enumerations = Vec::new();
    for index in indices.iter().take(MAX_ENUM_TYPES) {
        cancel.check()?;
        enumerations.extend(types.enumeration(*index));
    }
    let omitted = indices.len().saturating_sub(MAX_ENUM_TYPES);
    let narrow_integer_result = if signature.abi_known && signature.member.is_none() {
        types
            .strip_modifiers(signature.return_type)
            .and_then(|index| match index {
                0x10 | 0x20 | 0x30 | 0x68 | 0x69 | 0x70 => Some(crate::ir::Width::W8),
                0x11 | 0x21 | 0x31 | 0x71..=0x73 | 0x7a => Some(crate::ir::Width::W16),
                _ => None,
            })
    } else {
        None
    };
    let mut direct_base_layouts = BTreeMap::new();
    for base in imported
        .iter()
        .filter(|argument| {
            argument.by_pointer && argument.abi_position.is_some() && argument.layout.complete
        })
        .flat_map(|argument| &argument.layout.base_classes)
        .map(|base| base.type_index)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .take(MAX_DIRECT_BASE_LAYOUTS)
    {
        cancel.check()?;
        if let Some((index, class)) = types.class(base)
            && let Some(layout) = types.layout(index, &class)
            && layout.complete
            && !layout.vtable_pointers.is_empty()
            && !layout.introduced_virtual_methods.is_empty()
        {
            direct_base_layouts.insert(base, layout);
        }
    }
    let mut virtual_method_abis = BTreeMap::new();
    let layouts = imported
        .iter()
        .filter(|argument| argument.by_pointer && argument.abi_position.is_some())
        .map(|argument| &argument.layout)
        .chain(direct_base_layouts.values());
    for (layout, method) in layouts
        .filter(|layout| layout.complete)
        .flat_map(|layout| {
            layout
                .introduced_virtual_methods
                .iter()
                .map(move |method| (layout, method))
        })
        .take(MAX_VIRTUAL_METHOD_ABIS)
    {
        cancel.check()?;
        if let Some(abi) = types.virtual_method_abi(method.type_index, layout.type_index) {
            virtual_method_abis.insert((layout.type_index, method.type_index), abi);
        }
    }
    Ok(Some(ArgumentTypes {
        constructor,
        destructor,
        arguments: imported,
        direct_base_layouts,
        virtual_method_abis,
        enumerations,
        omitted_enumerations: (omitted > 0).then_some(omitted),
        narrow_integer_result,
        declared_signature: declared_signature.filter(|signature| {
            signature.result.is_some() || signature.parameters.iter().any(Option::is_some)
        }),
    }))
}

struct Signature<'a> {
    return_type: u32,
    member: Option<MemberSignature>,
    receiver: Option<(u32, u32)>,
    count: usize,
    arguments: Reader<'a>,
    call_and_attributes: u16,
    abi_known: bool,
}

struct MemberSignature {
    class: u32,
    this: u32,
    this_adjustment: i32,
}

impl<'a> Signature<'a> {
    fn constructor(
        &self,
        types: &Types<'_>,
        class: &[u8],
        procedure_name: Option<&[u8]>,
    ) -> Option<Constructor> {
        // The low byte is the calling convention. Accept only the normal Win64
        // convention with the exact CodeView instance-constructor attributes.
        let virtual_bases = match self.call_and_attributes {
            CV_FUNC_CONSTRUCTOR => false,
            CV_FUNC_CONSTRUCTOR_VIRTUAL_BASES => true,
            _ => return None,
        };
        let (unqualified, method) = self.lifetime_member(types, class, procedure_name)?;
        (method == unqualified).then_some(Constructor { virtual_bases })
    }

    fn destructor(&self, types: &Types<'_>, class: &[u8], procedure_name: Option<&[u8]>) -> bool {
        self.call_and_attributes == 0
            && self.count == 0
            && self
                .lifetime_member(types, class, procedure_name)
                .is_some_and(|(class, method)| method.strip_prefix('~') == Some(class))
    }

    fn lifetime_member<'b>(
        &self,
        types: &Types<'_>,
        class: &'b [u8],
        procedure_name: Option<&'b [u8]>,
    ) -> Option<(&'b str, &'b str)> {
        let member = self.member.as_ref()?;
        if member.this == 0
            || member.this_adjustment != 0
            || types.strip_modifiers(self.return_type)? != T_VOID
        {
            return None;
        }
        let class = std::str::from_utf8(class).ok()?;
        let unqualified = class.rsplit("::").next()?;
        let name = std::str::from_utf8(procedure_name?).ok()?;
        let method = name.strip_prefix(class)?.strip_prefix("::")?;
        (!unqualified.is_empty()).then_some((unqualified, method))
    }

    fn read(types: &Types<'a>, procedure: u32) -> Option<Self> {
        let (kind, mut record) = types.record(procedure)?;
        let return_type = record.u32()?;
        let mut member = match kind {
            LF_PROCEDURE => None,
            LF_MFUNCTION => Some(MemberSignature {
                class: record.u32()?,
                this: record.u32()?,
                this_adjustment: 0,
            }),
            _ => return None,
        };
        let call_and_attributes = record.u16()?;
        let parameters = usize::from(record.u16()?);
        let (argument_kind, mut arguments) = types.record(record.u32()?)?;
        if let Some(member) = &mut member {
            member.this_adjustment = record.u32()? as i32;
        }
        let unadjusted_this = member
            .as_ref()
            .is_none_or(|member| member.this_adjustment == 0);
        let receiver = member
            .as_ref()
            .filter(|member| member.this != 0)
            .map(|member| (member.class, member.this));
        record.padding()?;
        let count = usize::try_from(arguments.u32()?).ok()?;
        if !record.0.is_empty()
            || argument_kind != LF_ARGLIST
            || count != parameters
            || count > MAX_PARAMETERS
            || arguments.0.len() != count * 4
        {
            return None;
        }
        Some(Self {
            return_type,
            member,
            receiver,
            count,
            arguments,
            call_and_attributes,
            abi_known: call_and_attributes == 0
                && unadjusted_this
                && types.has_direct_return(return_type),
        })
    }
}

type DefinitionKey<'a> = (u16, bool, &'a [u8]);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CatalogRecord {
    Layout,
    Enumeration,
    Procedure,
}

pub(super) struct Types<'a> {
    first: u32,
    records: Vec<&'a [u8]>,
    definitions: BTreeMap<DefinitionKey<'a>, Option<u32>>,
}

impl<'a> Types<'a> {
    fn header(bytes: &'a [u8]) -> Option<(u32, usize, Reader<'a>)> {
        let mut header = Reader(bytes);
        if header.u32()? != TPI_V80 {
            return None;
        }
        let header_size = header.u32()? as usize;
        let first = header.u32()?;
        let count = usize::try_from(header.u32()?.checked_sub(first)?).ok()?;
        let size = header.u32()? as usize;
        if header_size < 56 || first < 0x1000 || count > MAX_TYPES || count > size / 4 {
            return None;
        }
        let stream = Reader(bytes.get(header_size..header_size.checked_add(size)?)?);
        Some((first, count, stream))
    }

    pub(super) fn read(
        bytes: &'a [u8],
        cancel: Cancellation<'_>,
    ) -> Result<Option<Self>, Cancelled> {
        cancel.check()?;
        let Some((first, count, mut stream)) = Self::header(bytes) else {
            return Ok(None);
        };
        let mut records = Vec::with_capacity(count);
        let mut definitions = BTreeMap::new();
        for i in 0..count {
            if i.is_multiple_of(256) {
                cancel.check()?;
            }
            let Some(raw) = stream.u16().and_then(|len| stream.take(usize::from(len))) else {
                return Ok(None);
            };
            let mut record = Reader(raw);
            let Some(kind) = record.u16() else {
                return Ok(None);
            };
            let definition_key = if kind == LF_ENUM {
                EnumRecord::parse(record)
                    .filter(|item| !item.forward)
                    .map(|item| item.key())
            } else {
                Class::parse(kind, record)
                    .filter(|item| !item.forward)
                    .map(|item| item.key())
            };
            if let Some(key) = definition_key {
                let index = first + i as u32;
                definitions
                    .entry(key)
                    .and_modify(|entry| *entry = None)
                    .or_insert(Some(index));
            }
            records.push(raw);
        }
        if !stream.0.is_empty() {
            return Ok(None);
        }
        Ok(Some(Self {
            first,
            records,
            definitions,
        }))
    }

    fn record(&self, index: u32) -> Option<(u16, Reader<'a>)> {
        let mut reader = Reader(self.records.get(index.checked_sub(self.first)? as usize)?);
        Some((reader.u16()?, reader))
    }

    pub(super) fn indices(&self) -> impl Iterator<Item = u32> + '_ {
        (0..self.records.len()).map(|offset| self.first + offset as u32)
    }

    pub(super) fn catalog_record(&self, index: u32) -> Option<CatalogRecord> {
        match self.record(index)?.0 {
            LF_CLASS | LF_STRUCTURE | LF_STRUCTURE19 | LF_UNION => Some(CatalogRecord::Layout),
            LF_ENUM => Some(CatalogRecord::Enumeration),
            LF_PROCEDURE | LF_MFUNCTION => Some(CatalogRecord::Procedure),
            _ => None,
        }
    }

    pub(super) fn catalog_definition(&self, index: u32, kind: CatalogRecord) -> Option<u32> {
        match kind {
            CatalogRecord::Layout => self.class(index).map(|(definition, _)| definition),
            CatalogRecord::Enumeration => {
                let (_, declaration) = self.enum_record(index)?;
                if declaration.forward {
                    *self.definitions.get(&declaration.key())?
                } else {
                    Some(index)
                }
            }
            CatalogRecord::Procedure => Some(index),
        }
    }

    pub(super) fn layout_by_index(
        &self,
        index: u32,
        cancel: Cancellation<'_>,
    ) -> Result<Option<Layout>, Cancelled> {
        cancel.check()?;
        let Some((index, class)) = self.class(index) else {
            return Ok(None);
        };
        let Some(mut layout) = self.layout(index, &class) else {
            return Ok(None);
        };
        let mut remaining = MAX_EMBEDDED_MEMBERS;
        self.expand_members(
            &mut layout,
            &mut Vec::new(),
            &mut remaining,
            &mut BTreeSet::new(),
            cancel,
        )?;
        Ok(Some(layout))
    }

    pub(super) fn procedure_type(&self, index: u32) -> Option<ProcedureType> {
        let Signature {
            return_type,
            member,
            count,
            mut arguments,
            call_and_attributes,
            ..
        } = Signature::read(self, index)?;
        let mut parameter_type_indices = Vec::with_capacity(count);
        for _ in 0..count {
            parameter_type_indices.push(arguments.u32()?);
        }
        // CodeView counts the terminal T_NOTYPE varargs marker in its list.
        let variadic = parameter_type_indices.last() == Some(&0);
        if variadic {
            parameter_type_indices.pop();
        }
        if parameter_type_indices.contains(&0) {
            return None;
        }
        let (class_type_index, this_type_index, this_adjustment) =
            member.map_or((None, None, None), |member| {
                (
                    Some(member.class),
                    (member.this != 0).then_some(member.this),
                    Some(member.this_adjustment),
                )
            });
        Some(ProcedureType {
            type_index: index,
            return_type_index: return_type,
            class_type_index,
            this_type_index,
            this_adjustment,
            calling_convention: call_and_attributes as u8,
            attributes: (call_and_attributes >> 8) as u8,
            parameter_type_indices,
            variadic,
        })
    }

    fn virtual_method_abi(&self, method: u32, owner: u32) -> Option<VirtualMethodAbi> {
        let mut signature = Signature::read(self, method)?;
        let (class, this) = signature.receiver?;
        if !signature.abi_known || self.class(self.strip_modifiers(class)?)?.0 != owner {
            return None;
        }
        let pointee = self.x64_pointer_pointee(self.strip_modifiers(this)?)?;
        let (index, qualifiers) = self.strip_modifiers_with_qualifiers(pointee)?;
        if self.class(index)?.0 != owner {
            return None;
        }
        let result = match self.strip_modifiers(signature.return_type)? {
            T_VOID => None,
            index => Some(self.call_value(index)?),
        };
        let parameters = (0..signature.count)
            .map(|_| self.call_value(self.strip_modifiers(signature.arguments.u32()?)?))
            .collect::<Option<_>>()?;
        Some(VirtualMethodAbi {
            this_const: qualifiers & 1 != 0,
            this_volatile: qualifiers & 2 != 0,
            parameters,
            result,
        })
    }

    fn strip_modifiers_with_qualifiers(&self, mut index: u32) -> Option<(u32, u16)> {
        let mut qualifiers = 0;
        for _ in 0..MAX_MODIFIERS {
            let (kind, mut data) = self.record(index)?;
            if kind != LF_MODIFIER {
                return Some((index, qualifiers));
            }
            index = data.u32()?;
            let flags = data.u16()?;
            data.padding()?;
            if flags & !3 != 0 || !data.0.is_empty() {
                return None;
            }
            qualifiers |= flags;
        }
        None
    }

    fn call_value(&self, index: u32) -> Option<CallValue> {
        if index < 0x1000 {
            return match index {
                0x40 => Some(CallValue::Scalar(ScalarWidth::W32)),
                0x41 => Some(CallValue::Scalar(ScalarWidth::W64)),
                0x08
                | 0x10..=0x13
                | 0x20..=0x23
                | 0x30..=0x33
                | 0x68..=0x69
                | 0x70..=0x77
                | 0x7a..=0x7b => integer_call_value(primitive_size(index)?),
                0x600..=0x6ff
                    if index & 0xff == T_VOID || primitive_size(index & 0xff).is_some() =>
                {
                    Some(CallValue::Integer(Width::W64))
                }
                _ => None,
            };
        }
        let (kind, data) = self.record(index)?;
        match kind {
            LF_POINTER => self
                .x64_pointer_pointee(index)
                .map(|_| CallValue::Integer(Width::W64)),
            LF_ENUM => {
                let (size, _) = self.enum_storage(EnumRecord::parse(data)?.underlying)?;
                integer_call_value(u64::from(size))
            }
            // Value aggregates and member pointers can have implicit transport.
            _ => None,
        }
    }

    fn x64_pointer_pointee(&self, index: u32) -> Option<u32> {
        let (LF_POINTER, mut data) = self.record(index)? else {
            return None;
        };
        let pointee = data.u32()?;
        if !is_x64_pointer(data.u32()?) {
            return None;
        }
        data.padding()?;
        data.0.is_empty().then_some(pointee)
    }

    fn strip_modifiers(&self, mut index: u32) -> Option<u32> {
        for _ in 0..MAX_MODIFIERS {
            if index < 0x1000 {
                return Some(index);
            }
            let (kind, mut data) = self.record(index)?;
            if kind != LF_MODIFIER {
                return Some(index);
            }
            index = data.u32()?;
        }
        None
    }

    fn class(&self, index: u32) -> Option<(u32, Class<'a>)> {
        let (kind, data) = self.record(index)?;
        let class = Class::parse(kind, data)?;
        if !class.forward {
            return Some((index, class));
        }
        let index = (*self.definitions.get(&class.key())?)?;
        let (kind, data) = self.record(index)?;
        Some((index, Class::parse(kind, data)?))
    }

    fn parameter(&self, index: u32) -> Option<(bool, Layout)> {
        let mut index = self.strip_modifiers(index)?;
        let (kind, mut data) = self.record(index)?;
        let by_pointer = kind == LF_POINTER;
        if by_pointer {
            index = self.strip_modifiers(data.u32()?)?;
            if !is_x64_pointer(data.u32()?) {
                return None;
            }
        }
        let (type_index, class) = self.class(index)?;
        Some((by_pointer, self.layout(type_index, &class)?))
    }

    fn layout(&self, type_index: u32, class: &Class<'_>) -> Option<Layout> {
        let mut layout = Layout {
            type_index,
            name: display_name(class.name),
            kind: match class.kind {
                LF_UNION => "union",
                LF_CLASS => "class",
                _ => "struct",
            },
            byte_size: class.size,
            fields: Vec::new(),
            base_classes: Vec::new(),
            vtable_pointers: Vec::new(),
            nested_types: Vec::new(),
            introduced_virtual_methods: Vec::new(),
            bitfield_storage: Vec::new(),
            complete: true,
        };
        self.members(class, &mut layout)?;
        Some(layout)
    }

    fn expand_members(
        &self,
        layout: &mut Layout,
        ancestors: &mut Vec<u32>,
        remaining: &mut usize,
        enum_indices: &mut BTreeSet<u32>,
        cancel: Cancellation<'_>,
    ) -> Result<(), Cancelled> {
        cancel.check()?;
        ancestors.push(layout.type_index);
        for field in &mut layout.fields {
            cancel.check()?;
            enum_indices.extend(field.enum_type_index);
            let Some(index) = self.strip_modifiers(field.type_index) else {
                continue;
            };
            let Some((LF_CLASS | LF_STRUCTURE | LF_STRUCTURE19 | LF_UNION, _)) = self.record(index)
            else {
                continue;
            };
            match self.embedded_layout(index, ancestors, remaining) {
                Ok(mut nested) => {
                    self.expand_members(&mut nested, ancestors, remaining, enum_indices, cancel)?;
                    field.embedded = Some(Box::new(nested));
                }
                Err(reason) => field.embedded_stop = Some(reason),
            }
        }
        ancestors.pop();
        Ok(())
    }

    fn embedded_layout(
        &self,
        index: u32,
        ancestors: &[u32],
        remaining: &mut usize,
    ) -> Result<Layout, EmbeddedStop> {
        let (index, class) = self.class(index).ok_or(EmbeddedStop::Unavailable)?;
        if ancestors.contains(&index) {
            return Err(EmbeddedStop::RecursiveType);
        }
        if ancestors.len() > MAX_EMBEDDED_DEPTH {
            return Err(EmbeddedStop::DepthLimit);
        }
        // Charge the layout itself so empty classes and repeated instances are bounded.
        let declared = 1 + usize::from(class.count);
        if declared > *remaining {
            return Err(EmbeddedStop::MemberLimit);
        }
        let layout = self
            .layout(index, &class)
            .ok_or(EmbeddedStop::Unavailable)?;
        let cost = declared.max(1 + layout.direct_member_count());
        *remaining = remaining
            .checked_sub(cost)
            .ok_or(EmbeddedStop::MemberLimit)?;
        Ok(layout)
    }

    fn members(&self, class: &Class<'_>, layout: &mut Layout) -> Option<()> {
        let mut members = 0;
        let mut current = class.fields;
        let mut seen = BTreeSet::new();
        while current != 0 {
            let mut list = self.field_list(current, &mut seen)?;
            current = 0;
            while !list.0.is_empty() {
                list.padding()?;
                if list.0.is_empty() {
                    break;
                }
                let kind = list.u16()?;
                if kind != LF_INDEX {
                    members += 1;
                    if members > MAX_FIELDS {
                        return None;
                    }
                }
                match kind {
                    LF_BCLASS => {
                        list.u16()?; // member attributes
                        let type_index = list.u32()?;
                        let offset = list.number()?;
                        let (kind, record) = self.record(type_index)?;
                        let declared = Class::parse(kind, record)?;
                        let resolved = self.class(type_index);
                        if offset >= class.size
                            || class.kind == LF_UNION
                            || kind == LF_UNION
                            || resolved
                                .as_ref()
                                .is_some_and(|(index, _)| *index == layout.type_index)
                        {
                            return None;
                        }
                        let object_byte_size =
                            resolved.map(|(_, base)| base.size).filter(|&size| size > 0);
                        layout.complete &= object_byte_size.is_some();
                        layout.base_classes.push(BaseClass {
                            name: display_name(declared.name),
                            type_index,
                            offset,
                            object_byte_size,
                        });
                    }
                    LF_VBCLASS | LF_IVBCLASS => {
                        list.take(10)?; // attributes, base type, and vbptr type
                        list.number()?; // vbptr offset
                        list.number()?; // vbtable index
                        layout.complete = false;
                    }
                    LF_MEMBER => {
                        list.u16()?; // member attributes
                        let type_index = list.u32()?;
                        let offset = list.number()?;
                        let name = display_name(list.cstr()?);
                        let bitfield = self.bitfield_layout(type_index);
                        let array = self.array_layout(type_index);
                        let semantic_type = bitfield
                            .map(|(_, layout)| layout.storage_type_index)
                            .or_else(|| array.as_ref().map(|array| array.element_type_index))
                            .unwrap_or(type_index);
                        let enum_type_index = self
                            .enum_record(semantic_type)
                            .filter(|(_, record)| self.enum_storage(record.underlying).is_some())
                            .map(|(index, _)| index);
                        let byte_size = bitfield
                            .map(|(size, _)| size)
                            .or_else(|| self.byte_size(type_index));
                        if offset > class.size
                            || byte_size.is_some_and(|size| size > class.size - offset)
                        {
                            return None;
                        }
                        layout.complete &= byte_size.is_some();
                        layout.fields.push(Field {
                            name,
                            offset,
                            type_index,
                            byte_size,
                            array,
                            bitfield: bitfield.map(|(_, layout)| layout),
                            enum_type_index,
                            embedded: None,
                            embedded_stop: None,
                            observed_accesses: Vec::new(),
                        });
                    }
                    LF_STMEMBER => {
                        list.take(6)?;
                        list.cstr()?;
                    }
                    LF_VFUNCTAB | LF_VFUNCOFF => {
                        if list.u16()? != 0 || class.kind == LF_UNION || class.size < 8 {
                            return None;
                        }
                        let type_index = list.u32()?;
                        let object_offset = if kind == LF_VFUNCOFF {
                            let offset = u64::from(list.u32()?);
                            if offset > class.size - 8 {
                                return None;
                            }
                            Some(offset)
                        } else {
                            None
                        };
                        if let Some((shape_type_index, declared_slots)) =
                            self.vtable_shape(type_index)
                        {
                            layout.vtable_pointers.push(VtablePointer {
                                type_index,
                                shape_type_index,
                                declared_slots,
                                object_offset,
                            });
                        } else {
                            layout.complete = false;
                        }
                    }
                    LF_NESTTYPE | LF_NESTTYPEEX => {
                        let attributes = list.u16()?;
                        if kind == LF_NESTTYPE && attributes != 0 {
                            return None;
                        }
                        let type_index = list.u32()?;
                        let name = display_name(list.cstr()?);
                        if (type_index < 0x1000
                            && (type_index == 3 || primitive_size(type_index).is_some()))
                            || self.record(type_index).is_some()
                        {
                            layout.nested_types.push(NestedType { name, type_index });
                        } else {
                            layout.complete = false;
                        }
                    }
                    LF_METHOD => {
                        let overloads = usize::from(list.u16()?);
                        members = (members - 1_usize).checked_add(overloads)?;
                        if overloads == 0 || members > MAX_FIELDS {
                            return None;
                        }
                        list.u32()?;
                        list.cstr()?;
                    }
                    LF_ONEMETHOD => {
                        let method_property = (list.u16()? >> 2) & 7;
                        let type_index = list.u32()?;
                        let slot_offset = if matches!(method_property, 4 | 6) {
                            Some(list.u32()?)
                        } else {
                            None
                        };
                        let name = list.cstr()?;
                        if let Some(slot_offset) = slot_offset {
                            if slot_offset.is_multiple_of(8)
                                && self
                                    .record(type_index)
                                    .is_some_and(|(leaf, _)| leaf == LF_MFUNCTION)
                            {
                                layout
                                    .introduced_virtual_methods
                                    .push(IntroducedVirtualMethod {
                                        name: display_name(name),
                                        type_index,
                                        slot_offset,
                                    });
                            } else {
                                layout.complete = false;
                            }
                        }
                    }
                    LF_INDEX => {
                        current = list.field_list_continuation()?;
                    }
                    _ => {
                        layout.complete = false;
                        return Some(());
                    }
                }
            }
        }
        layout.complete &= usize::from(class.count) == members;
        Some(())
    }

    fn vtable_shape(&self, index: u32) -> Option<(u32, u16)> {
        let (LF_POINTER, mut pointer) = self.record(index)? else {
            return None;
        };
        let table = pointer.u32()?;
        if !is_x64_pointer(pointer.u32()?) {
            return None;
        }
        pointer.padding()?;
        if !pointer.0.is_empty() {
            return None;
        }
        let (LF_VTSHAPE, mut shape) = self.record(table)? else {
            return None;
        };
        let slots = shape.u16()?;
        shape.take(usize::from(slots).div_ceil(2))?;
        shape.padding()?;
        (slots != 0 && shape.0.is_empty()).then_some((table, slots))
    }

    fn field_list(&self, index: u32, seen: &mut BTreeSet<u32>) -> Option<Reader<'a>> {
        if seen.len() >= MAX_FIELD_LISTS || !seen.insert(index) {
            return None;
        }
        let (kind, list) = self.record(index)?;
        (kind == LF_FIELDLIST).then_some(list)
    }

    fn enum_record(&self, index: u32) -> Option<(u32, EnumRecord<'a>)> {
        let index = self.strip_modifiers(index)?;
        let (LF_ENUM, data) = self.record(index)? else {
            return None;
        };
        Some((index, EnumRecord::parse(data)?))
    }

    fn enum_storage(&self, index: u32) -> Option<(u8, bool)> {
        let index = self.strip_modifiers(index)?;
        let signed = match index {
            0x10..=0x13 | 0x68 | 0x70 | 0x72 | 0x74 | 0x76 => true,
            0x20..=0x23 | 0x30 | 0x69 | 0x71 | 0x73 | 0x75 | 0x77 | 0x7a | 0x7b => false,
            _ => return None,
        };
        Some((u8::try_from(primitive_size(index)?).ok()?, signed))
    }

    fn declared_value(&self, index: u32) -> Option<crate::ir::types::solve::DeclaredValue> {
        use crate::ir::types::solve::{DeclaredValue, ValueType};
        let index = self.strip_modifiers(index)?;
        if self
            .call_value(index)
            .is_some_and(|value| matches!(value, CallValue::Integer(Width::W64)))
            && (0x600..=0x6ff).contains(&index)
        {
            return Some(DeclaredValue {
                width: Width::W64,
                ty: ValueType::Pointer,
            });
        }
        // CodeView's plain char record does not encode /J signedness.
        if index == 0x70 {
            return None;
        }
        let (bytes, signed) = self.enum_storage(index)?;
        let width = match bytes {
            1 => Width::W8,
            2 => Width::W16,
            4 => Width::W32,
            8 => Width::W64,
            _ => return None,
        };
        let ty = if signed {
            ValueType::Signed
        } else {
            ValueType::Unsigned
        };
        Some(DeclaredValue { width, ty })
    }

    pub(super) fn enumeration(&self, index: u32) -> Option<Enumeration> {
        let (type_index, record) = self.enum_record(index)?;
        let (byte_size, signed) = self.enum_storage(record.underlying)?;
        let (status, enumerators) = match self.enum_values(&record, byte_size, signed) {
            Some(values) if values.len() == usize::from(record.count) => {
                (EnumeratorStatus::Complete, values)
            }
            Some(values) => (EnumeratorStatus::Truncated, values),
            None => (EnumeratorStatus::Unavailable, Vec::new()),
        };
        Some(Enumeration {
            type_index,
            name: display_name(record.name),
            underlying_type_index: record.underlying,
            byte_size,
            signed,
            declared_count: record.count,
            status,
            enumerators,
        })
    }

    fn enum_values(
        &self,
        record: &EnumRecord<'_>,
        byte_size: u8,
        signed: bool,
    ) -> Option<Vec<Enumerator>> {
        if record.forward {
            return None;
        }
        let width = u32::from(byte_size) * 8;
        let modulus = 1_i128 << width;
        let signed_half = modulus / 2;
        let boolean = self.strip_modifiers(record.underlying)? == 0x30;
        let range = if signed {
            -signed_half..signed_half
        } else if boolean {
            0..2
        } else {
            0..modulus
        };
        let count = usize::from(record.count);
        let mut values = Vec::new();
        let mut current = record.fields;
        let mut seen = BTreeSet::new();
        while current != 0 {
            let mut list = self.field_list(current, &mut seen)?;
            current = 0;
            loop {
                list.padding()?;
                if list.0.is_empty() {
                    break;
                }
                match list.u16()? {
                    LF_ENUMERATE if values.len() < count => {
                        list.u16()?; // member attributes
                        let mut value = list.integer()?;
                        // Producers can encode either signed form of the declared bit pattern.
                        if !signed && !boolean && (-signed_half..0).contains(&value) {
                            value += modulus;
                        } else if signed && (signed_half..modulus).contains(&value) {
                            value -= modulus;
                        }
                        let name = display_name(list.cstr()?);
                        if !range.contains(&value) || name.is_empty() {
                            return None;
                        }
                        values.push(Enumerator {
                            name,
                            value: value.to_string(),
                        });
                        if count > MAX_ENUM_VALUES && values.len() == MAX_ENUM_VALUES {
                            return Some(values);
                        }
                    }
                    LF_INDEX => current = list.field_list_continuation()?,
                    _ => return None,
                }
            }
        }
        (values.len() == count).then_some(values)
    }

    fn byte_size(&self, index: u32) -> Option<u64> {
        let index = self.strip_modifiers(index)?;
        if index < 0x1000 {
            return primitive_size(index);
        }
        let (kind, mut data) = self.record(index)?;
        match kind {
            LF_POINTER => {
                data.u32()?;
                is_x64_pointer(data.u32()?).then_some(8)
            }
            LF_ARRAY => array_record(data).map(|(_, size)| size),
            LF_ENUM => Some(u64::from(
                self.enum_storage(EnumRecord::parse(data)?.underlying)?.0,
            )),
            LF_STRUCTURE | LF_STRUCTURE19 | LF_CLASS | LF_UNION => Some(self.class(index)?.1.size),
            _ => None,
        }
    }

    fn array_layout(&self, index: u32) -> Option<ArrayLayout> {
        let mut index = self.strip_modifiers(index)?;
        let mut outer = None;
        for _ in 0..MAX_ARRAY_DEPTH {
            let (kind, record) = self.record(index)?;
            if kind != LF_ARRAY {
                return outer;
            }
            let (element_type_index, size) = array_record(record)?;
            let element_byte_size = self.byte_size(element_type_index)?;
            if size == 0 || size.checked_rem(element_byte_size)? != 0 {
                return None;
            }
            outer.get_or_insert_with(|| ArrayLayout {
                element_type_index,
                element_byte_size,
                count: size / element_byte_size,
                indexed_accesses: Vec::new(),
            });
            index = self.strip_modifiers(element_type_index)?;
            if index < 0x1000 || self.record(index)?.0 != LF_ARRAY {
                return outer;
            }
        }
        None
    }

    fn bitfield_layout(&self, index: u32) -> Option<(u64, BitfieldLayout)> {
        let (LF_BITFIELD, mut record) = self.record(self.strip_modifiers(index)?)? else {
            return None;
        };
        let storage_type_index = record.u32()?;
        let &[bit_size, bit_offset] = record.take(2)? else {
            return None;
        };
        let mut storage = self.strip_modifiers(storage_type_index)?;
        if storage >= 0x1000 {
            let (LF_ENUM, enumeration) = self.record(storage)? else {
                return None;
            };
            storage = self.strip_modifiers(EnumRecord::parse(enumeration)?.underlying)?;
        }
        let size = match storage {
            0x10..=0x14 | 0x20..=0x24 | 0x30..=0x34 | 0x68..=0x69 | 0x70..=0x7b => {
                primitive_size(storage)?
            }
            _ => return None,
        };
        (bit_size != 0 && u64::from(bit_size) + u64::from(bit_offset) <= size * 8).then_some((
            size,
            BitfieldLayout {
                storage_type_index,
                bit_offset,
                bit_size,
            },
        ))
    }

    fn has_direct_return(&self, index: u32) -> bool {
        let Some(index) = self.strip_modifiers(index) else {
            return false;
        };
        if index < 0x1000 {
            return index == 3 || primitive_size(index).is_some_and(|width| width <= 8);
        }
        match self.record(index) {
            Some((LF_POINTER, mut record)) => {
                record.u32().is_some() && record.u32().is_some_and(is_x64_pointer)
            }
            Some((LF_ENUM, record)) => EnumRecord::parse(record)
                .and_then(|record| self.enum_storage(record.underlying))
                .is_some(),
            _ => false,
        }
    }
}

fn integer_call_value(bytes: u64) -> Option<CallValue> {
    let width = match bytes {
        1 => Width::W8,
        2 => Width::W16,
        4 => Width::W32,
        8 => Width::W64,
        _ => return None,
    };
    Some(CallValue::Integer(width))
}

fn array_record(mut data: Reader<'_>) -> Option<(u32, u64)> {
    let element = data.u32()?;
    data.u32()?; // index type
    Some((element, data.number()?))
}

fn primitive_size(index: u32) -> Option<u64> {
    if index & 0xf00 == 0x600 {
        return Some(8);
    }
    match index {
        0x10 | 0x20 | 0x30 | 0x68 | 0x69 | 0x70 => Some(1),
        0x11 | 0x21 | 0x31 | 0x46 | 0x71..=0x73 | 0x7a => Some(2),
        0x08 | 0x12 | 0x22 | 0x32 | 0x40 | 0x45 | 0x74..=0x75 | 0x7b => Some(4),
        0x13 | 0x23 | 0x33 | 0x41 | 0x76..=0x77 => Some(8),
        0x14 | 0x24 | 0x43 | 0x78..=0x79 => Some(16),
        _ => None,
    }
}

fn is_x64_pointer(attributes: u32) -> bool {
    let size = (attributes >> 13) & 0x3f;
    attributes & 0x1f == 0x0c && (attributes >> 5) & 7 == 0 && matches!(size, 0 | 8)
}

struct EnumRecord<'a> {
    count: u16,
    underlying: u32,
    fields: u32,
    name: &'a [u8],
    unique: Option<&'a [u8]>,
    forward: bool,
}

impl<'a> EnumRecord<'a> {
    fn parse(mut data: Reader<'a>) -> Option<Self> {
        let count = data.u16()?;
        let properties = data.u16()?;
        let underlying = data.u32()?;
        let fields = data.u32()?;
        let name = data.cstr()?;
        let unique = if properties & 0x200 != 0 {
            Some(data.cstr()?)
        } else {
            None
        };
        Some(Self {
            count,
            underlying,
            fields,
            name,
            unique,
            forward: properties & 0x80 != 0,
        })
    }

    fn key(&self) -> DefinitionKey<'a> {
        (
            LF_ENUM,
            self.unique.is_some(),
            self.unique.unwrap_or(self.name),
        )
    }
}

struct Class<'a> {
    kind: u16,
    count: u16,
    fields: u32,
    size: u64,
    name: &'a [u8],
    unique: Option<&'a [u8]>,
    forward: bool,
}

impl<'a> Class<'a> {
    fn parse(kind: u16, mut data: Reader<'a>) -> Option<Self> {
        let (count, properties, fields) = match kind {
            LF_STRUCTURE19 => {
                let properties = data.u32()? as u16;
                let fields = data.u32()?;
                data.take(8)?;
                (data.u16()?, properties, fields)
            }
            LF_CLASS | LF_STRUCTURE | LF_UNION => {
                let values = (data.u16()?, data.u16()?, data.u32()?);
                if kind != LF_UNION {
                    data.take(8)?;
                }
                values
            }
            _ => return None,
        };
        let size = data.number()?;
        let name = data.cstr()?;
        let unique = if properties & 0x200 != 0 {
            Some(data.cstr()?)
        } else {
            None
        };
        Some(Self {
            kind,
            count,
            fields,
            size,
            name,
            unique,
            forward: properties & 0x80 != 0,
        })
    }

    fn key(&self) -> DefinitionKey<'a> {
        let kind = if self.kind == LF_STRUCTURE19 {
            LF_STRUCTURE
        } else {
            self.kind
        };
        (
            kind,
            self.unique.is_some(),
            self.unique.unwrap_or(self.name),
        )
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let (prefix, tail) = self.0.split_at_checked(count)?;
        self.0 = tail;
        Some(prefix)
    }
    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.take(2)?.try_into().ok()?))
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }
    fn cstr(&mut self) -> Option<&'a [u8]> {
        let len = self.0.iter().position(|&byte| byte == 0)?;
        let text = self.take(len)?;
        self.take(1)?;
        Some(text)
    }
    fn number(&mut self) -> Option<u64> {
        u64::try_from(self.integer()?).ok()
    }
    fn integer(&mut self) -> Option<i128> {
        match self.u16()? {
            value @ 0..=0x7fff => Some(i128::from(value)),
            0x8000 => Some(i128::from(self.take(1)?[0] as i8)),
            0x8001 => Some(i128::from(self.u16()? as i16)),
            0x8002 => Some(i128::from(self.u16()?)),
            0x8003 => Some(i128::from(self.u32()? as i32)),
            0x8004 => Some(i128::from(self.u32()?)),
            0x8009 => Some(i128::from(self.u64()? as i64)),
            0x800a => Some(i128::from(self.u64()?)),
            _ => None,
        }
    }
    fn field_list_continuation(&mut self) -> Option<u32> {
        if self.u16()? != 0 {
            return None;
        }
        let index = self.u32()?;
        self.padding()?;
        self.0.is_empty().then_some(index)
    }
    fn padding(&mut self) -> Option<()> {
        if let Some(&pad @ 0xf1..=0xff) = self.0.first() {
            let count = usize::from(pad & 0xf);
            if self
                .take(count)?
                .iter()
                .copied()
                .ne((0..count).map(|i| pad - i as u8))
            {
                return None;
            }
        }
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_layouts_stop_at_cycles_and_expansion_limits() {
        let structure = |field_list: u32| {
            let mut bytes = LF_STRUCTURE.to_le_bytes().to_vec();
            bytes.extend_from_slice(&1u16.to_le_bytes());
            bytes.extend_from_slice(&0u16.to_le_bytes());
            bytes.extend_from_slice(&field_list.to_le_bytes());
            bytes.extend_from_slice(&[0; 8]);
            bytes.extend_from_slice(&4u16.to_le_bytes());
            bytes.extend_from_slice(b"record\0");
            bytes
        };
        let member = |child: u32| {
            let mut bytes = LF_FIELDLIST.to_le_bytes().to_vec();
            bytes.extend_from_slice(&LF_MEMBER.to_le_bytes());
            bytes.extend_from_slice(&0u16.to_le_bytes());
            bytes.extend_from_slice(&child.to_le_bytes());
            bytes.extend_from_slice(&0u16.to_le_bytes());
            bytes.extend_from_slice(b"child\0");
            bytes
        };
        let mut records = Vec::new();
        for offset in 0..=MAX_EMBEDDED_DEPTH {
            let index = 0x1000 + 2 * offset as u32;
            records.push(structure(index + 1));
            let child = if offset == MAX_EMBEDDED_DEPTH {
                0x1000
            } else {
                index + 2
            };
            records.push(member(child));
        }
        let types = Types {
            first: 0x1000,
            records: records.iter().map(Vec::as_slice).collect(),
            definitions: BTreeMap::new(),
        };
        let expand = |start, mut remaining| {
            let (_, class) = types.class(start).unwrap();
            let mut root = types.layout(start, &class).unwrap();
            types
                .expand_members(
                    &mut root,
                    &mut Vec::new(),
                    &mut remaining,
                    &mut BTreeSet::new(),
                    Cancellation::NEVER,
                )
                .unwrap();
            root
        };
        let root = expand(0x1000, MAX_EMBEDDED_MEMBERS);
        let mut child = &root;
        for _ in 0..MAX_EMBEDDED_DEPTH {
            child = child.fields[0].embedded.as_ref().unwrap();
        }
        assert_eq!(
            child.fields[0].embedded_stop,
            Some(EmbeddedStop::RecursiveType)
        );
        let limited = expand(0x1000, 1);
        assert_eq!(
            limited.fields[0].embedded_stop,
            Some(EmbeddedStop::MemberLimit)
        );

        let (_, class) = types.class(0x1002).unwrap();
        let mut remaining = MAX_EMBEDDED_MEMBERS;
        let parents: Vec<u32> = (0..=MAX_EMBEDDED_DEPTH as u32).collect();
        assert_eq!(
            types.embedded_layout(0x1002, &parents, &mut remaining),
            Err(EmbeddedStop::DepthLimit)
        );
        assert_eq!(types.layout(0x1002, &class).unwrap().fields.len(), 1);
    }

    #[test]
    fn enum_lists_follow_continuations_and_report_limits_without_inventing_values() {
        let enumeration = |count: u16, fields: u32, underlying: u32| {
            let mut bytes = Vec::from(LF_ENUM.to_le_bytes());
            bytes.extend_from_slice(&count.to_le_bytes());
            bytes.extend_from_slice(&0u16.to_le_bytes());
            bytes.extend_from_slice(&underlying.to_le_bytes());
            bytes.extend_from_slice(&fields.to_le_bytes());
            bytes.extend_from_slice(b"options\0");
            bytes
        };
        let list = |values: &[u16], continuation: Option<u32>| {
            let mut bytes = Vec::from(LF_FIELDLIST.to_le_bytes());
            for value in values {
                bytes.extend_from_slice(&LF_ENUMERATE.to_le_bytes());
                bytes.extend_from_slice(&0u16.to_le_bytes());
                bytes.extend_from_slice(&value.to_le_bytes());
                bytes.extend_from_slice(format!("option_{value}\0").as_bytes());
            }
            if let Some(index) = continuation {
                bytes.extend_from_slice(&LF_INDEX.to_le_bytes());
                bytes.extend_from_slice(&0u16.to_le_bytes());
                bytes.extend_from_slice(&index.to_le_bytes());
            }
            bytes
        };
        let many: Vec<_> = (0..=MAX_ENUM_VALUES as u16).collect();
        let records = [
            enumeration(2, 0x1004, 0x69),
            enumeration(many.len() as u16, 0x1006, 0x69),
            enumeration(1, 0x1007, 0x69),
            enumeration(1, 0x1008, 0x69),
            list(&[4], Some(0x1005)),
            list(&[5], None),
            list(&many, None),
            list(&[256], None),
            list(&[], Some(0x1008)),
            enumeration(1, 0x100a, 0x68),
            list(&[255], None),
        ];
        let types = Types {
            first: 0x1000,
            records: records.iter().map(Vec::as_slice).collect(),
            definitions: BTreeMap::new(),
        };
        let linked = types.enumeration(0x1000).unwrap();
        assert_eq!(linked.status, EnumeratorStatus::Complete);
        let values: Vec<_> = linked
            .enumerators
            .iter()
            .map(|item| item.value.as_str())
            .collect();
        assert_eq!(values, ["4", "5"]);
        let capped = types.enumeration(0x1001).unwrap();
        assert_eq!(capped.status, EnumeratorStatus::Truncated);
        assert_eq!(capped.enumerators.len(), MAX_ENUM_VALUES);
        let signed_bits = types.enumeration(0x1009).unwrap();
        assert_eq!(signed_bits.status, EnumeratorStatus::Complete);
        assert_eq!(signed_bits.enumerators[0].value, "-1");
        for index in [0x1002, 0x1003] {
            let unavailable = types.enumeration(index).unwrap();
            assert_eq!(unavailable.status, EnumeratorStatus::Unavailable);
            assert!(unavailable.enumerators.is_empty());
            assert_eq!(types.byte_size(index), Some(1));
        }
    }

    #[test]
    fn bitfields_require_integer_storage_and_a_bounded_bit_range() {
        let field = |storage: u32, size: u8, offset: u8| {
            let mut bytes = Vec::from(LF_BITFIELD.to_le_bytes());
            bytes.extend_from_slice(&storage.to_le_bytes());
            bytes.extend_from_slice(&[size, offset]);
            bytes
        };
        let mut enumeration = Vec::from(LF_ENUM.to_le_bytes());
        enumeration.extend_from_slice(&[0; 4]);
        enumeration.extend_from_slice(&0x75u32.to_le_bytes());
        enumeration.extend_from_slice(&0u32.to_le_bytes());
        enumeration.extend_from_slice(b"flag_values\0");
        let records = [
            field(0x75, 7, 25),
            field(0x75, 8, 25),
            field(0x40, 4, 0),
            field(0x75, 0, 0),
            field(0x1005, 8, 0),
            enumeration,
        ];
        let types = Types {
            first: 0x1000,
            records: records.iter().map(Vec::as_slice).collect(),
            definitions: BTreeMap::new(),
        };
        let (bytes, valid) = types.bitfield_layout(0x1000).unwrap();
        assert_eq!(
            (
                bytes,
                valid.storage_type_index,
                valid.bit_offset,
                valid.bit_size
            ),
            (4, 0x75, 25, 7)
        );
        assert_eq!(types.bitfield_layout(0x1004).unwrap().0, 4);
        for index in 0x1001..=0x1003 {
            assert!(types.bitfield_layout(index).is_none());
        }
    }

    #[test]
    fn array_shape_requires_integral_nonrecursive_elements() {
        let record = |element: u32, size: u16| {
            let mut bytes = Vec::from(LF_ARRAY.to_le_bytes());
            bytes.extend_from_slice(&element.to_le_bytes());
            bytes.extend_from_slice(&0x75u32.to_le_bytes());
            bytes.extend_from_slice(&size.to_le_bytes());
            bytes.push(0);
            bytes
        };
        let records = [
            record(0x75, 16),
            record(0x1000, 32),
            record(0x75, 5),
            record(0x1003, 16),
            record(0x1005, 16),
            record(0x1004, 16),
        ];
        let types = Types {
            first: 0x1000,
            records: records.iter().map(Vec::as_slice).collect(),
            definitions: BTreeMap::new(),
        };
        let array = types.array_layout(0x1000).unwrap();
        assert_eq!(
            (
                array.element_type_index,
                array.element_byte_size,
                array.count
            ),
            (0x75, 4, 4)
        );
        let nested = types.array_layout(0x1001).unwrap();
        assert_eq!((nested.element_byte_size, nested.count), (16, 2));
        for index in 0x1002..=0x1005 {
            assert!(types.array_layout(index).is_none());
        }
    }

    #[test]
    fn constructor_requires_exact_flags_signature_and_qualified_name() {
        let types = Types {
            first: 0x1000,
            records: Vec::new(),
            definitions: BTreeMap::new(),
        };
        let mut signature = Signature {
            return_type: T_VOID,
            member: Some(MemberSignature {
                class: 0x1000,
                this: 0x1001,
                this_adjustment: 0,
            }),
            receiver: Some((0x1000, 0x1001)),
            count: 0,
            arguments: Reader(&[]),
            call_and_attributes: CV_FUNC_CONSTRUCTOR,
            abi_known: false,
        };
        let class = b"outer::Widget";
        let name: &[u8] = b"outer::Widget::Widget";
        assert_eq!(
            signature.constructor(&types, class, Some(name)),
            Some(Constructor {
                virtual_bases: false
            })
        );
        signature.call_and_attributes = CV_FUNC_CONSTRUCTOR_VIRTUAL_BASES;
        assert_eq!(
            signature.constructor(&types, class, Some(name)),
            Some(Constructor {
                virtual_bases: true
            })
        );
        for bad_name in [
            b"outer::Widget::other".as_slice(),
            b"other::Widget::Widget",
            b"outer::Widget::~Widget",
            b"outer::Widget::Widget\xff",
        ] {
            assert!(
                signature
                    .constructor(&types, class, Some(bad_name))
                    .is_none()
            );
        }
        assert!(signature.constructor(&types, class, None).is_none());
        for flags in [0, 0x0300, 0x0400, 0x0700, 0x0201, 0x8200] {
            signature.call_and_attributes = flags;
            assert!(signature.constructor(&types, class, Some(name)).is_none());
        }
        signature.call_and_attributes = CV_FUNC_CONSTRUCTOR;
        signature.return_type = 0x75;
        assert!(signature.constructor(&types, class, Some(name)).is_none());
        signature.return_type = T_VOID;
        signature.member.as_mut().unwrap().this_adjustment = -8;
        assert!(signature.constructor(&types, class, Some(name)).is_none());
    }

    #[test]
    fn destructor_requires_plain_instance_signature_and_exact_class_name() {
        let types = Types {
            first: 0x1000,
            records: Vec::new(),
            definitions: BTreeMap::new(),
        };
        let mut signature = Signature {
            return_type: T_VOID,
            member: Some(MemberSignature {
                class: 0x1000,
                this: 0x1001,
                this_adjustment: 0,
            }),
            receiver: Some((0x1000, 0x1001)),
            count: 0,
            arguments: Reader(&[]),
            call_and_attributes: 0,
            abi_known: true,
        };
        let class = b"outer::Widget";
        let name: &[u8] = b"outer::Widget::~Widget";
        assert!(signature.destructor(&types, class, Some(name)));
        for other in [
            b"outer::Widget::Widget".as_slice(),
            b"outer::Widget::~Other",
            b"other::Widget::~Widget",
            b"outer::Widget::`scalar deleting destructor'",
        ] {
            assert!(!signature.destructor(&types, class, Some(other)));
        }
        signature.count = 1;
        assert!(!signature.destructor(&types, class, Some(name)));
        signature.count = 0;
        signature.return_type = 0x75;
        assert!(!signature.destructor(&types, class, Some(name)));
        signature.return_type = T_VOID;
        signature.call_and_attributes = 0x0200;
        assert!(!signature.destructor(&types, class, Some(name)));
        signature.call_and_attributes = 0;
        signature.member.as_mut().unwrap().this_adjustment = 8;
        assert!(!signature.destructor(&types, class, Some(name)));
    }

    #[test]
    fn rejects_oversized_truncated_and_inconsistent_argument_lists() {
        let mut records = Vec::new();
        records.extend_from_slice(&14u16.to_le_bytes());
        records.extend_from_slice(&LF_PROCEDURE.to_le_bytes());
        records.extend_from_slice(&[0; 6]);
        records.extend_from_slice(&1u16.to_le_bytes());
        records.extend_from_slice(&0x1001u32.to_le_bytes());
        records.extend_from_slice(&10u16.to_le_bytes());
        records.extend_from_slice(&LF_ARGLIST.to_le_bytes());
        let count_offset = 56 + records.len();
        records.extend_from_slice(&1u32.to_le_bytes());
        records.extend_from_slice(&0x75u32.to_le_bytes()); // scalar argument
        let mut tpi = vec![0; 56];
        for (i, value) in [TPI_V80, 56, 0x1000, 0x1002, records.len() as u32]
            .into_iter()
            .enumerate()
        {
            tpi[i * 4..i * 4 + 4].copy_from_slice(&value.to_le_bytes());
        }
        tpi.extend(records);
        let read = |bytes: &[u8]| {
            read_arguments_cancellable(bytes, 0x1000, None, Cancellation::NEVER).unwrap()
        };
        assert!(read(&tpi).unwrap().arguments.is_empty());
        assert!(read(&tpi[..tpi.len() - 1]).is_none());
        let checks = std::cell::Cell::new(0);
        let cancel = || {
            checks.set(checks.get() + 1);
            checks.get() == 2
        };
        assert!(
            read_arguments_cancellable(&tpi, 0x1000, None, Cancellation::new(&cancel)).is_err()
        );
        for count in [0_u32, 2, u32::MAX] {
            tpi[count_offset..count_offset + 4].copy_from_slice(&count.to_le_bytes());
            assert!(read(&tpi).is_none());
        }
    }
}
