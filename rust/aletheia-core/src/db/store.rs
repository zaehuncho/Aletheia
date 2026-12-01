//! Transaction contracts shared by database backends.

use super::Error;
use super::schema::{Key, Metadata};

pub trait Store {
    type Read<'a>: ReadTxn
    where
        Self: 'a;
    type Write<'a>: WriteTxn
    where
        Self: 'a;

    fn metadata(&self) -> &Metadata;
    fn read(&self) -> Result<Self::Read<'_>, Error>;
    fn write(&self) -> Result<Self::Write<'_>, Error>;
}

pub trait ReadTxn {
    fn revision(&self) -> u64;
    fn get(&self, key: &Key) -> Result<Option<Vec<u8>>, Error>;

    /// Visit matching rows in ascending key order at this transaction's revision.
    fn scan_prefix(
        &self,
        prefix: &Key,
        visit: impl FnMut(&Key, &[u8]) -> Result<(), Error>,
    ) -> Result<(), Error>;
}

pub trait WriteTxn {
    fn put(&mut self, key: Key, value: Vec<u8>) -> Result<(), Error>;
    fn remove_prefix(&mut self, prefix: &Key) -> Result<(), Error>;

    /// Publish the staged changes and return the new revision.
    /// Dropping a transaction discards any staged changes.
    fn commit(self) -> Result<u64, Error>;
}
