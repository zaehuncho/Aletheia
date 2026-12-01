//! Logical analysis database and its in-memory backend.

pub mod codec;
pub mod memory;
pub mod project_v1;
pub mod schema;
pub mod store;

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("unsupported analysis database schema major {0}")]
    SchemaMajor(u16),
    #[error("unsupported {table:?} record version {version}")]
    RecordVersion { table: schema::Table, version: u8 },
    #[error("invalid {0:?} database record")]
    Record(schema::Table),
    #[error("{field} exceeds its limit of {limit}")]
    Limit { field: &'static str, limit: usize },
    #[error("project v1 supports up to {limit} {field}")]
    ProjectRows { field: &'static str, limit: usize },
    #[error("invalid SHA-256 identity")]
    Identity,
    #[error("analysis database lock is poisoned")]
    Lock,
    #[error("analysis database revision is exhausted")]
    Revision,
    #[error("analysis database backend: {0}")]
    Backend(String),
}
