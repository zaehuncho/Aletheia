//! In-memory store with pinned read snapshots and one staged writer.

use super::Error;
use super::codec::{decode_metadata, encode_metadata};
use super::schema::{Key, Metadata, Table};
use super::store::{ReadTxn, Store, WriteTxn};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, RwLock};

type Rows = BTreeMap<Key, Vec<u8>>;

pub struct MemoryStore {
    metadata: Metadata,
    current: RwLock<MemoryRead>,
    writer: Mutex<()>,
}

impl MemoryStore {
    pub fn new(engine_version: &str) -> Result<Self, Error> {
        Self::from_metadata_bytes(&encode_metadata(&Metadata::current(engine_version))?)
    }

    pub fn from_metadata_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let metadata = decode_metadata(bytes)?;
        let rows = BTreeMap::from([(Key::new(Table::Meta, &[])?, bytes.to_vec())]);
        Ok(Self {
            metadata,
            current: RwLock::new(MemoryRead {
                revision: 0,
                rows: Arc::new(rows),
            }),
            writer: Mutex::new(()),
        })
    }
}

impl Store for MemoryStore {
    type Read<'a> = MemoryRead;
    type Write<'a> = MemoryWrite<'a>;

    fn metadata(&self) -> &Metadata {
        &self.metadata
    }

    fn read(&self) -> Result<Self::Read<'_>, Error> {
        Ok(self.current.read().map_err(|_| Error::Lock)?.clone())
    }

    fn write(&self) -> Result<Self::Write<'_>, Error> {
        // Recover an abandoned writer after unwinding. It held a private snapshot.
        let guard = self
            .writer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(MemoryWrite {
            current: &self.current,
            staged: self.read()?,
            _guard: guard,
        })
    }
}

#[derive(Clone)]
pub struct MemoryRead {
    revision: u64,
    rows: Arc<Rows>,
}

impl ReadTxn for MemoryRead {
    fn revision(&self) -> u64 {
        self.revision
    }

    fn get(&self, key: &Key) -> Result<Option<Vec<u8>>, Error> {
        Ok(self.rows.get(key).cloned())
    }

    fn scan_prefix(
        &self,
        prefix: &Key,
        mut visit: impl FnMut(&Key, &[u8]) -> Result<(), Error>,
    ) -> Result<(), Error> {
        for (key, value) in matching_rows(&self.rows, prefix) {
            visit(key, value)?;
        }
        Ok(())
    }
}

pub struct MemoryWrite<'a> {
    current: &'a RwLock<MemoryRead>,
    staged: MemoryRead,
    _guard: MutexGuard<'a, ()>,
}

impl WriteTxn for MemoryWrite<'_> {
    fn put(&mut self, key: Key, value: Vec<u8>) -> Result<(), Error> {
        check_writable(key.table())?;
        key.table().check_record_size(&value)?;
        Arc::make_mut(&mut self.staged.rows).insert(key, value);
        Ok(())
    }

    fn remove_prefix(&mut self, prefix: &Key) -> Result<(), Error> {
        check_writable(prefix.table())?;
        let keys: Vec<Key> = matching_rows(&self.staged.rows, prefix)
            .map(|(key, _)| key.clone())
            .collect();
        let rows = Arc::make_mut(&mut self.staged.rows);
        for key in keys {
            rows.remove(&key);
        }
        Ok(())
    }

    fn commit(mut self) -> Result<u64, Error> {
        let revision = self.staged.revision.checked_add(1).ok_or(Error::Revision)?;
        self.staged.revision = revision;
        *self.current.write().map_err(|_| Error::Lock)? = self.staged;
        Ok(revision)
    }
}

fn matching_rows<'a>(
    rows: &'a Rows,
    prefix: &'a Key,
) -> impl Iterator<Item = (&'a Key, &'a Vec<u8>)> {
    rows.range(prefix.clone()..).take_while(|(key, _)| {
        key.table() == prefix.table() && key.bytes().starts_with(prefix.bytes())
    })
}

fn check_writable(table: Table) -> Result<(), Error> {
    if table == Table::Meta {
        return Err(Error::Record(Table::Meta));
    }
    Ok(())
}
