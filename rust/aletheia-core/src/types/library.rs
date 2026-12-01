use super::{LibraryId, NamedType, Origin, SCHEMA_VERSION, TypeId, TypeKind, TypeRef};
use crate::arch::ArchId;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub(super) const MAX_JSON_BYTES: usize = 16 * 1024 * 1024;
pub(super) const MAX_TEXT_BYTES: usize = 4096;
const MAX_TYPES: usize = 1_000_000;
const MAX_ITEMS: usize = 65_536;

/// Lookup precedence, highest first. Same-layer matches are ambiguous.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LibraryLayer {
    Project,
    Pdb,
    Dwarf,
    Shared,
    Headers,
    Win32,
    Runtime,
    Builtin,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LibraryTarget {
    pub arch: ArchId,
    pub pointer_bytes: u8,
    pub abi: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LibrarySource {
    pub kind: LibraryLayer,
    pub identity: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeLibrary {
    schema_version: u32,
    pub id: LibraryId,
    pub name: String,
    pub version: String,
    pub target: LibraryTarget,
    pub source: LibrarySource,
    pub types: Vec<NamedType>,
}

#[derive(Debug, thiserror::Error)]
pub enum LibraryError {
    #[error("unsupported type library schema {0}")]
    Schema(u32),
    #[error("type library {field} exceeds its limit of {limit}")]
    Limit { field: &'static str, limit: usize },
    #[error("type library pointer size differs from the architecture")]
    PointerSize,
    #[error("type library contains an invalid local reference {0:?}")]
    Reference(TypeRef),
    #[error("type library id {0:?} is already in use")]
    LibraryId(LibraryId),
    #[error("invalid type library JSON: {0}")]
    Json(#[from] serde_json::Error),
}

impl TypeLibrary {
    pub fn new(
        id: LibraryId,
        name: impl Into<String>,
        version: impl Into<String>,
        target: LibraryTarget,
        source: LibrarySource,
        types: Vec<NamedType>,
    ) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            id,
            name: name.into(),
            version: version.into(),
            target,
            source,
            types,
        }
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self, LibraryError> {
        within(bytes.len(), "JSON document", MAX_JSON_BYTES)?;
        let library: TypeLibrary = serde_json::from_slice(bytes)?;
        library.validate()?;
        Ok(library)
    }

    pub fn to_json(&self) -> Result<Vec<u8>, LibraryError> {
        self.validate()?;
        let bytes = serde_json::to_vec(self)?;
        within(bytes.len(), "JSON document", MAX_JSON_BYTES)?;
        Ok(bytes)
    }

    pub fn validate(&self) -> Result<(), LibraryError> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(LibraryError::Schema(self.schema_version));
        }
        if u16::from(self.target.pointer_bytes) != self.target.arch.address_bytes() {
            return Err(LibraryError::PointerSize);
        }
        for text in [
            &self.name,
            &self.version,
            &self.target.abi,
            &self.source.identity,
        ] {
            validate_text(text)?;
        }
        within(self.types.len(), "types", MAX_TYPES)?;
        for named in &self.types {
            if let Some(name) = &named.name {
                validate_text(name)?;
            }
            validate_origin(&named.origin)?;
            self.validate_kind(&named.kind)?;
        }
        Ok(())
    }

    fn validate_kind(&self, kind: &TypeKind) -> Result<(), LibraryError> {
        let reference = |r: TypeRef| {
            if r.library == self.id && (r.id.0 as usize) >= self.types.len() {
                return Err(LibraryError::Reference(r));
            }
            Ok(())
        };
        match kind {
            TypeKind::Pointer { target, .. } | TypeKind::Typedef { target } => reference(*target)?,
            TypeKind::Array { element, .. } => reference(*element)?,
            TypeKind::Record(record) => {
                within(record.members.len(), "record members", MAX_ITEMS)?;
                within(record.bases.len(), "base types", MAX_ITEMS)?;
                for member in &record.members {
                    reference(member.ty)?;
                    if let Some(name) = &member.name {
                        validate_text(name)?;
                    }
                }
                for base in &record.bases {
                    reference(base.ty)?;
                }
                if let Some(shape) = &record.vtable {
                    within(shape.slots.len(), "vtable slots", MAX_ITEMS)?;
                    for slot in shape.slots.iter().flatten() {
                        reference(*slot)?;
                    }
                }
            }
            TypeKind::Enum { underlying, values } => {
                reference(*underlying)?;
                within(values.len(), "enum values", MAX_ITEMS)?;
                for value in values {
                    validate_text(&value.name)?;
                }
            }
            TypeKind::Function(function) => {
                reference(function.ret)?;
                within(function.params.len(), "function parameters", MAX_ITEMS)?;
                for parameter in &function.params {
                    reference(parameter.ty)?;
                    if let Some(name) = &parameter.name {
                        validate_text(name)?;
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }
}

fn validate_origin(origin: &Origin) -> Result<(), LibraryError> {
    match origin {
        Origin::Win32 { qualified_name, .. } => validate_text(qualified_name)?,
        Origin::Header { sha256, .. } => validate_text(sha256)?,
        Origin::Analyst { op_id } => validate_text(op_id)?,
        Origin::Library {
            name,
            version,
            digest,
        } => {
            validate_text(name)?;
            validate_text(version)?;
            validate_text(digest)?;
        }
        _ => {}
    }
    Ok(())
}

fn validate_text(text: &str) -> Result<(), LibraryError> {
    within(text.len(), "text field", MAX_TEXT_BYTES)
}

fn within(len: usize, field: &'static str, limit: usize) -> Result<(), LibraryError> {
    if len > limit {
        return Err(LibraryError::Limit { field, limit });
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup {
    Missing,
    Found {
        selected: TypeRef,
        shadowed: Vec<TypeRef>,
    },
    Ambiguous {
        candidates: Vec<TypeRef>,
        shadowed: Vec<TypeRef>,
    },
}

struct IndexedLibrary {
    layer: LibraryLayer,
    library: TypeLibrary,
    names: BTreeMap<String, Vec<TypeId>>,
    unnamed: Vec<TypeId>,
}

#[derive(Default)]
pub struct TypeStore {
    libraries: BTreeMap<LibraryId, IndexedLibrary>,
}

impl TypeStore {
    pub fn insert(
        &mut self,
        layer: LibraryLayer,
        library: TypeLibrary,
    ) -> Result<(), LibraryError> {
        library.validate()?;
        let id = library.id;
        if self.libraries.contains_key(&id) {
            return Err(LibraryError::LibraryId(id));
        }
        let mut names: BTreeMap<String, Vec<TypeId>> = BTreeMap::new();
        let mut unnamed = Vec::new();
        for (position, named) in (0u32..).zip(&library.types) {
            if let Some(name) = &named.name {
                names
                    .entry(name.clone())
                    .or_default()
                    .push(TypeId(position));
            } else {
                unnamed.push(TypeId(position));
            }
        }
        self.libraries.insert(
            id,
            IndexedLibrary {
                library,
                names,
                unnamed,
                layer,
            },
        );
        Ok(())
    }

    pub fn get(&self, reference: TypeRef) -> Option<&NamedType> {
        self.libraries
            .get(&reference.library)?
            .library
            .types
            .get(reference.id.0 as usize)
    }

    pub(super) fn target(&self, id: LibraryId) -> Option<&LibraryTarget> {
        Some(&self.libraries.get(&id)?.library.target)
    }

    pub(super) fn identity_candidates<'a>(
        &'a self,
        arch: ArchId,
        name: Option<&'a str>,
    ) -> impl Iterator<Item = (LibraryLayer, TypeRef)> + 'a {
        self.libraries
            .iter()
            .filter(move |(_, indexed)| indexed.library.target.arch == arch)
            .flat_map(move |(&library, indexed)| {
                let ids = match name {
                    Some(name) => indexed.names.get(name).map_or(&[][..], Vec::as_slice),
                    None => &indexed.unnamed,
                };
                ids.iter()
                    .map(move |&id| (indexed.layer, TypeRef { library, id }))
            })
    }

    pub fn lookup(&self, name: &str, arch: ArchId) -> Lookup {
        self.lookup_layers(name, arch, |_| true)
    }

    /// Resolve an exact display name in Win32 metadata for the requested architecture.
    pub fn lookup_win32(&self, name: &str, arch: ArchId) -> Lookup {
        self.lookup_layers(name, arch, |layer| layer == LibraryLayer::Win32)
    }

    fn lookup_layers(
        &self,
        name: &str,
        arch: ArchId,
        include: impl Fn(LibraryLayer) -> bool,
    ) -> Lookup {
        let mut hits = Vec::new();
        for (&library, indexed) in &self.libraries {
            if indexed.library.target.arch == arch
                && include(indexed.layer)
                && let Some(ids) = indexed.names.get(name)
            {
                hits.extend(
                    ids.iter()
                        .map(|&id| (indexed.layer, TypeRef { library, id })),
                );
            }
        }
        lookup_hits(hits)
    }
}

pub(super) fn lookup_hits(mut hits: Vec<(LibraryLayer, TypeRef)>) -> Lookup {
    hits.sort_unstable();
    let Some(&(first_layer, _)) = hits.first() else {
        return Lookup::Missing;
    };
    let (top, other) = hits.split_at(hits.partition_point(|&(layer, _)| layer == first_layer));
    let shadowed = other.iter().map(|&(_, ty)| ty).collect();
    match top {
        [(_, selected)] => Lookup::Found {
            selected: *selected,
            shadowed,
        },
        _ => Lookup::Ambiguous {
            candidates: top.iter().map(|&(_, ty)| ty).collect(),
            shadowed,
        },
    }
}
