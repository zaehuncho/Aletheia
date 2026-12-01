//! Shared type identities, declarations, libraries, and native layouts.

mod identity;
pub mod layout;
mod library;
mod model;
pub mod print;

pub use identity::{TYPE_IDENTITY_VERSION, TypeIdentity, TypeIdentityError};
pub use library::{
    LibraryError, LibraryLayer, LibrarySource, LibraryTarget, Lookup, TypeLibrary, TypeStore,
};
pub use model::{
    Base, Bitfield, CharUnit, Convention, EnumValue, FunctionType, LibraryId, Member, NamedType,
    Origin, Parameter, Record, RecordKind, RuntimeScheme, Sign, TypeId, TypeKind, TypeRef,
    VtableShape,
};

pub const SCHEMA_VERSION: u32 = 1;
