//! MSVC x86 and x64 data layout for scalar types and plain records.

use super::{Bitfield, CharUnit, Member, Record, RecordKind, TypeKind, TypeRef, TypeStore};
use crate::arch::ArchId;
use std::collections::{BTreeMap, BTreeSet};

const MAX_DEPTH: usize = 128;
const MAX_DEPENDENCIES: usize = 65_536;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    pub size: u64,
    pub alignment: u64,
    /// Member locations in declaration order, also through typedefs.
    pub members: Vec<MemberLayout>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemberLayout {
    pub offset: u64,
    /// A bitfield reports its allocation unit size, or zero for a barrier.
    pub size: u64,
    pub bit_offset: Option<u16>,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum LayoutError {
    #[error("MSVC layout is unavailable for {0:?}")]
    Architecture(ArchId),
    #[error("missing type reference {0:?}")]
    Missing(TypeRef),
    #[error("type {0:?} has no complete object layout")]
    Incomplete(TypeRef),
    #[error("type {0:?} has an unsupported scalar size of {1} bytes")]
    ScalarSize(TypeRef, u8),
    #[error("pointer at {0:?} has size {1}, expected {2} bytes")]
    PointerSize(TypeRef, u8, u8),
    #[error("type {0:?} must be an integer type")]
    NotIntegral(TypeRef),
    #[error("by-value recursion through {0:?}")]
    Recursive(TypeRef),
    #[error("inheritance and vtable layout require an explicit ABI model for {0:?}")]
    Inheritance(TypeRef),
    #[error("invalid MSVC packing size {0}")]
    Packing(u8),
    #[error("invalid width or name for bitfield member {0}")]
    Bitfield(usize),
    #[error("member {member} declares offset {declared}, computed {computed}")]
    Offset {
        member: usize,
        declared: u64,
        computed: u64,
    },
    #[error("member {member} declares bit offset {declared}, computed {computed}")]
    BitOffset {
        member: usize,
        declared: u16,
        computed: u16,
    },
    #[error("record declares size {declared}, computed {computed}")]
    RecordSize { declared: u64, computed: u64 },
    #[error("type layout arithmetic overflow")]
    Overflow,
    #[error("type layout dependency limit exceeded")]
    Dependencies,
}

pub fn msvc(store: &TypeStore, ty: TypeRef, arch: ArchId) -> Result<Layout, LayoutError> {
    // See Microsoft's /Zp (Struct Member Alignment) documentation.
    let (pointer_bytes, default_pack) = match arch {
        ArchId::X86_32 => (4, 8),
        ArchId::X86_64 => (8, 16),
        _ => return Err(LayoutError::Architecture(arch)),
    };
    let mut context = Context {
        store,
        pointer_bytes,
        default_pack,
        active: BTreeSet::new(),
        known: BTreeMap::new(),
    };
    let mut members = Vec::new();
    let shape = context.measure(ty, Some(&mut members))?;
    Ok(Layout {
        size: shape.size,
        alignment: shape.alignment,
        members,
    })
}

#[derive(Clone, Copy)]
struct Shape {
    size: u64,
    alignment: u64,
    integral: bool,
}

impl Shape {
    fn object(size: u64, alignment: u64) -> Self {
        Self {
            size,
            alignment,
            integral: false,
        }
    }

    fn scalar(size: u8, integral: bool) -> Self {
        let size = u64::from(size);
        Self {
            size,
            alignment: size,
            integral,
        }
    }
}

struct Context<'a> {
    store: &'a TypeStore,
    pointer_bytes: u8,
    default_pack: u8,
    active: BTreeSet<TypeRef>,
    known: BTreeMap<TypeRef, Shape>,
}

impl Context<'_> {
    fn measure(
        &mut self,
        ty: TypeRef,
        members: Option<&mut Vec<MemberLayout>>,
    ) -> Result<Shape, LayoutError> {
        if members.is_none()
            && let Some(&layout) = self.known.get(&ty)
        {
            return Ok(layout);
        }
        if self.active.contains(&ty) {
            return Err(LayoutError::Recursive(ty));
        }
        if self.active.len() == MAX_DEPTH
            || self.known.len() + self.active.len() >= MAX_DEPENDENCIES
        {
            return Err(LayoutError::Dependencies);
        }
        self.active.insert(ty);
        let result = self.resolve(ty, members);
        self.active.remove(&ty);
        let layout = result?;
        self.known.insert(ty, layout);
        Ok(layout)
    }

    fn resolve(
        &mut self,
        ty: TypeRef,
        members: Option<&mut Vec<MemberLayout>>,
    ) -> Result<Shape, LayoutError> {
        let named = self.store.get(ty).ok_or(LayoutError::Missing(ty))?;
        match &named.kind {
            TypeKind::Void {} | TypeKind::Function(_) | TypeKind::Opaque { .. } => {
                Err(LayoutError::Incomplete(ty))
            }
            TypeKind::Bool { bytes } | TypeKind::Int { bytes, .. } => match bytes {
                1 | 2 | 4 | 8 => Ok(Shape::scalar(*bytes, true)),
                _ => Err(LayoutError::ScalarSize(ty, *bytes)),
            },
            TypeKind::Char { unit } => {
                let bytes = match unit {
                    CharUnit::Ansi => 1,
                    CharUnit::Utf16 => 2,
                };
                Ok(Shape::scalar(bytes, true))
            }
            TypeKind::Float {
                bytes: bytes @ (4 | 8),
            } => Ok(Shape::scalar(*bytes, false)),
            TypeKind::Float { bytes } => Err(LayoutError::ScalarSize(ty, *bytes)),
            TypeKind::Pointer { bytes, .. } => {
                if *bytes != self.pointer_bytes {
                    return Err(LayoutError::PointerSize(ty, *bytes, self.pointer_bytes));
                }
                Ok(Shape::scalar(*bytes, false))
            }
            TypeKind::Array { element, count } => {
                let count = count.ok_or(LayoutError::Incomplete(ty))?;
                let element = self.measure(*element, None)?;
                Ok(Shape::object(
                    element
                        .size
                        .checked_mul(count)
                        .ok_or(LayoutError::Overflow)?,
                    element.alignment,
                ))
            }
            TypeKind::Record(record) => self.record(ty, record, members),
            TypeKind::Enum { underlying, .. } => self.integral(*underlying),
            TypeKind::Typedef { target } => self.measure(*target, members),
            TypeKind::Unknown { bytes } => Ok(Shape::object(*bytes, 1)),
        }
    }

    fn integral(&mut self, ty: TypeRef) -> Result<Shape, LayoutError> {
        let shape = self.measure(ty, None)?;
        if !shape.integral {
            return Err(LayoutError::NotIntegral(ty));
        }
        Ok(shape)
    }

    fn record(
        &mut self,
        ty: TypeRef,
        record: &Record,
        mut members: Option<&mut Vec<MemberLayout>>,
    ) -> Result<Shape, LayoutError> {
        if !record.complete {
            return Err(LayoutError::Incomplete(ty));
        }
        if !record.bases.is_empty() || record.vtable.is_some() {
            return Err(LayoutError::Inheritance(ty));
        }
        let pack = record.packing.unwrap_or(self.default_pack);
        if !matches!(pack, 1 | 2 | 4 | 8 | 16) {
            return Err(LayoutError::Packing(pack));
        }
        let mut state = RecordState {
            union: record.record_kind == RecordKind::Union,
            pack: u64::from(pack),
            alignment: 1,
            end: 0,
            unit: None,
        };
        for (index, member) in record.members.iter().enumerate() {
            let placed = match member.bitfield {
                Some(bits) => state.bitfield(index, member, bits, self.integral(member.ty)?)?,
                None => state.member(self.measure(member.ty, None)?)?,
            };
            if let Some(declared) = member.offset
                && declared != placed.offset
            {
                return Err(LayoutError::Offset {
                    member: index,
                    declared,
                    computed: placed.offset,
                });
            }
            if let Some(members) = &mut members {
                members.push(placed);
            }
        }

        let size = align_up(state.end.max(1), state.alignment)?;
        if let Some(declared) = record.byte_size
            && declared != size
        {
            return Err(LayoutError::RecordSize {
                declared,
                computed: size,
            });
        }
        Ok(Shape::object(size, state.alignment))
    }
}

struct BitUnit {
    offset: u64,
    bytes: u64,
    used: u16,
}

struct RecordState {
    union: bool,
    pack: u64,
    alignment: u64,
    end: u64,
    unit: Option<BitUnit>,
}

impl RecordState {
    fn allocate(&mut self, shape: Shape) -> Result<u64, LayoutError> {
        let alignment = shape.alignment.min(self.pack);
        self.alignment = self.alignment.max(alignment);
        if self.union {
            self.end = self.end.max(shape.size);
            return Ok(0);
        }
        let offset = align_up(self.end, alignment)?;
        self.end = offset
            .checked_add(shape.size)
            .ok_or(LayoutError::Overflow)?;
        Ok(offset)
    }

    fn member(&mut self, shape: Shape) -> Result<MemberLayout, LayoutError> {
        self.unit = None;
        Ok(MemberLayout {
            offset: self.allocate(shape)?,
            size: shape.size,
            bit_offset: None,
        })
    }

    fn bitfield(
        &mut self,
        index: usize,
        member: &Member,
        field: Bitfield,
        shape: Shape,
    ) -> Result<MemberLayout, LayoutError> {
        // Integral scalar layouts are at most eight bytes.
        let bits = (shape.size * 8) as u16;
        if field.width > bits || (field.width == 0 && member.name.is_some()) {
            return Err(LayoutError::Bitfield(index));
        }
        let (offset, bit_offset, size) = if field.width == 0 {
            if self.unit.take().is_some() {
                let alignment = shape.alignment.min(self.pack);
                self.alignment = self.alignment.max(alignment);
                self.end = align_up(self.end, alignment)?;
            }
            (if self.union { 0 } else { self.end }, 0, 0)
        } else if !self.union
            && let Some(unit) = &mut self.unit
            && unit.bytes == shape.size
            && unit.used + field.width <= bits
        {
            let start = unit.used;
            unit.used += field.width;
            (unit.offset, start, unit.bytes)
        } else {
            let offset = self.allocate(shape)?;
            self.unit = Some(BitUnit {
                offset,
                bytes: shape.size,
                used: field.width,
            });
            (offset, 0, shape.size)
        };
        if let Some(declared) = field.lsb
            && declared != bit_offset
        {
            return Err(LayoutError::BitOffset {
                member: index,
                declared,
                computed: bit_offset,
            });
        }
        Ok(MemberLayout {
            offset,
            size,
            bit_offset: Some(bit_offset),
        })
    }
}

fn align_up(end: u64, alignment: u64) -> Result<u64, LayoutError> {
    let remainder = end % alignment;
    if remainder == 0 {
        return Ok(end);
    }
    end.checked_add(alignment - remainder)
        .ok_or(LayoutError::Overflow)
}
