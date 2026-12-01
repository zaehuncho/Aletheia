//! Structural type identities independent of a store's arena indices.

use super::library::{MAX_JSON_BYTES, MAX_TEXT_BYTES, lookup_hits};
use super::{FunctionType, Lookup, Record, TypeKind, TypeRef, TypeStore};
use crate::arch::ArchId;
use crate::cancellation::{Cancellation, Cancelled};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub const TYPE_IDENTITY_VERSION: u8 = 1;
const MAX_DEPTH: usize = 128;
const MAX_VISITS: usize = 8192;
const DOMAIN: &[u8] = b"aletheia.type-identity/1\0";

/// A saved type's structural hash and the fields used to find candidates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeIdentity {
    pub version: u8,
    pub arch: ArchId,
    pub name: Option<String>,
    pub sha256: String,
}

impl TypeIdentity {
    pub(crate) const MAX_NAME_BYTES: usize = MAX_TEXT_BYTES;

    pub fn is_valid(&self) -> bool {
        self.version == TYPE_IDENTITY_VERSION
            && self
                .name
                .as_ref()
                .is_none_or(|name| name.len() <= Self::MAX_NAME_BYTES)
            && self.sha256.len() == 64
            && self
                .sha256
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    }
}

#[derive(Debug, thiserror::Error)]
pub enum TypeIdentityError {
    #[error("missing type reference {0:?}")]
    MissingReference(TypeRef),
    #[error("invalid or unsupported type identity")]
    InvalidIdentity,
    #[error("the type shape exceeds the identity work limit")]
    Budget,
    #[error("cannot encode the type shape: {0}")]
    Encoding(#[from] serde_json::Error),
    #[error(transparent)]
    Cancelled(#[from] Cancelled),
}

impl TypeStore {
    /// Identify a type by its named structure, ABI, and referenced types.
    /// Import provenance and arena indices carry no weight in the digest.
    pub fn type_identity(
        &self,
        ty: TypeRef,
        cancel: Cancellation<'_>,
    ) -> Result<TypeIdentity, TypeIdentityError> {
        cancel.check()?;
        let named = self
            .get(ty)
            .ok_or(TypeIdentityError::MissingReference(ty))?;
        let target = self
            .target(ty.library)
            .ok_or(TypeIdentityError::MissingReference(ty))?;
        let digest = Encoder::new(self, cancel).digest(ty)?;
        Ok(TypeIdentity {
            version: TYPE_IDENTITY_VERSION,
            arch: target.arch,
            name: named.name.clone(),
            sha256: hex_digest(digest.bytes),
        })
    }

    /// Resolve a saved shape using the normal library precedence for exact matches.
    pub fn resolve_type_identity(
        &self,
        identity: &TypeIdentity,
        cancel: Cancellation<'_>,
    ) -> Result<Lookup, TypeIdentityError> {
        cancel.check()?;
        if !identity.is_valid() {
            return Err(TypeIdentityError::InvalidIdentity);
        }
        let mut hits = Vec::new();
        let mut incomplete = None;
        for (layer, ty) in self.identity_candidates(identity.arch, identity.name.as_deref()) {
            cancel.check()?;
            match Encoder::new(self, cancel).digest(ty) {
                Ok(digest) => {
                    if hex_digest(digest.bytes) == identity.sha256 {
                        hits.push((layer, ty));
                    }
                }
                Err(error @ TypeIdentityError::Cancelled(_)) => return Err(error),
                Err(error) => {
                    incomplete.get_or_insert(error);
                }
            }
        }
        if hits.is_empty()
            && let Some(error) = incomplete
        {
            return Err(error);
        }
        Ok(lookup_hits(hits))
    }
}

fn hex_digest(bytes: [u8; 32]) -> String {
    use std::fmt::Write;

    let mut text = String::with_capacity(64);
    for byte in bytes {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

#[derive(Clone, Copy)]
struct ShapeDigest {
    bytes: [u8; 32],
    recursive: bool,
}

struct Encoder<'a, 'c> {
    store: &'a TypeStore,
    cancel: Cancellation<'c>,
    active: Vec<TypeRef>,
    acyclic: BTreeMap<TypeRef, ShapeDigest>,
    remaining_visits: usize,
    remaining_bytes: usize,
}

impl<'a, 'c> Encoder<'a, 'c> {
    fn new(store: &'a TypeStore, cancel: Cancellation<'c>) -> Self {
        Self {
            store,
            cancel,
            active: Vec::new(),
            acyclic: BTreeMap::new(),
            remaining_visits: MAX_VISITS,
            remaining_bytes: MAX_JSON_BYTES,
        }
    }

    fn digest(&mut self, ty: TypeRef) -> Result<ShapeDigest, TypeIdentityError> {
        self.cancel.check()?;
        self.remaining_visits = self
            .remaining_visits
            .checked_sub(1)
            .ok_or(TypeIdentityError::Budget)?;
        if let Some(digest) = self.acyclic.get(&ty) {
            return Ok(*digest);
        }
        if let Some(index) = self.active.iter().position(|&ancestor| ancestor == ty) {
            let mut hash = Sha256::new();
            hash.update(DOMAIN);
            hash.update(b"back-edge\0");
            hash.update(((self.active.len() - index) as u32).to_le_bytes());
            return Ok(ShapeDigest {
                bytes: hash.finalize().into(),
                recursive: true,
            });
        }
        if self.active.len() == MAX_DEPTH {
            return Err(TypeIdentityError::Budget);
        }
        let store = self.store;
        let named = store
            .get(ty)
            .ok_or(TypeIdentityError::MissingReference(ty))?;
        let target = store
            .target(ty.library)
            .ok_or(TypeIdentityError::MissingReference(ty))?;
        let mut hash = Sha256::new();
        hash.update(DOMAIN);
        hash.update(b"node\0");
        self.value(&mut hash, &(target, &named.name))?;
        self.active.push(ty);
        let shape = self.kind(&mut hash, &named.kind);
        self.active.pop();
        let digest = ShapeDigest {
            bytes: hash.finalize().into(),
            recursive: shape?,
        };
        // Recursive hashes carry distances to ancestors. Reuse only hashes
        // whose meaning is independent of the path into the node.
        if !digest.recursive {
            self.acyclic.insert(ty, digest);
        }
        Ok(digest)
    }

    fn value(
        &mut self,
        hash: &mut Sha256,
        value: &impl Serialize,
    ) -> Result<(), TypeIdentityError> {
        self.cancel.check()?;
        let bytes = serde_json::to_vec(value)?;
        self.remaining_bytes = self
            .remaining_bytes
            .checked_sub(bytes.len() + 1)
            .ok_or(TypeIdentityError::Budget)?;
        // JSON encodes embedded NULs as escapes, keeping this separator
        // distinct from every byte of a value. Edges have a fixed size.
        hash.update(bytes);
        hash.update([0]);
        Ok(())
    }

    fn edge(&mut self, hash: &mut Sha256, ty: TypeRef) -> Result<bool, TypeIdentityError> {
        let digest = self.digest(ty)?;
        hash.update(digest.bytes);
        Ok(digest.recursive)
    }

    fn kind(&mut self, hash: &mut Sha256, kind: &TypeKind) -> Result<bool, TypeIdentityError> {
        match kind {
            TypeKind::Pointer { target, bytes } => {
                self.value(hash, &("pointer", bytes))?;
                self.edge(hash, *target)
            }
            TypeKind::Array { element, count } => {
                self.value(hash, &("array", count))?;
                self.edge(hash, *element)
            }
            TypeKind::Typedef { target } => {
                self.value(hash, &"typedef")?;
                self.edge(hash, *target)
            }
            TypeKind::Enum { underlying, values } => {
                self.value(hash, &("enum", values.len()))?;
                for value in values {
                    self.value(hash, value)?;
                }
                self.edge(hash, *underlying)
            }
            TypeKind::Record(record) => self.record(hash, record),
            TypeKind::Function(function) => self.function(hash, function),
            TypeKind::Void {}
            | TypeKind::Bool { bytes: _ }
            | TypeKind::Int { bytes: _, sign: _ }
            | TypeKind::Char { unit: _ }
            | TypeKind::Float { bytes: _ }
            | TypeKind::Opaque { bytes: _ }
            | TypeKind::Unknown { bytes: _ } => {
                self.value(hash, kind)?;
                Ok(false)
            }
        }
    }

    fn record(&mut self, hash: &mut Sha256, record: &Record) -> Result<bool, TypeIdentityError> {
        let Record {
            record_kind,
            byte_size,
            packing,
            members,
            bases,
            vtable,
            complete,
        } = record;
        self.value(
            hash,
            &(
                "record",
                record_kind,
                byte_size,
                packing,
                complete,
                members.len(),
                bases.len(),
            ),
        )?;
        let mut recursive = false;
        for member in members {
            self.value(hash, &(&member.name, member.offset, member.bitfield))?;
            recursive |= self.edge(hash, member.ty)?;
        }
        for base in bases {
            self.value(hash, &(base.offset, base.r#virtual))?;
            recursive |= self.edge(hash, base.ty)?;
        }
        self.value(
            hash,
            &vtable
                .as_ref()
                .map(|table| (table.offset, table.slots.len())),
        )?;
        if let Some(table) = vtable {
            for slot in &table.slots {
                self.value(hash, &slot.is_some())?;
                if let Some(ty) = slot {
                    recursive |= self.edge(hash, *ty)?;
                }
            }
        }
        Ok(recursive)
    }

    fn function(
        &mut self,
        hash: &mut Sha256,
        function: &FunctionType,
    ) -> Result<bool, TypeIdentityError> {
        let FunctionType {
            ret,
            params,
            convention,
            variadic,
            noreturn,
        } = function;
        self.value(
            hash,
            &("function", convention, variadic, noreturn, params.len()),
        )?;
        let mut recursive = self.edge(hash, *ret)?;
        for parameter in params {
            self.value(hash, &parameter.name)?;
            recursive |= self.edge(hash, parameter.ty)?;
        }
        Ok(recursive)
    }
}
