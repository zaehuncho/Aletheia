//! Bounded little-endian record codecs.

use super::Error;
use super::schema::{MAX_ENGINE_VERSION_BYTES, Metadata, SCHEMA_MAJOR, Table};

const MAGIC: &[u8; 11] = b"aletheia-db";
const VERSION: u8 = 1;

pub fn encode_metadata(metadata: &Metadata) -> Result<Vec<u8>, Error> {
    let mut writer = Writer::new();
    writer.raw(MAGIC);
    writer.raw(&metadata.schema_major.to_le_bytes());
    writer.raw(&metadata.schema_minor.to_le_bytes());
    writer.string(
        &metadata.engine_version,
        "engine version",
        MAX_ENGINE_VERSION_BYTES,
    )?;
    Ok(writer.finish())
}

pub fn decode_metadata(bytes: &[u8]) -> Result<Metadata, Error> {
    let mut reader = Reader::new(Table::Meta, bytes)?;
    if reader.array::<11>()? != *MAGIC {
        return Err(Error::Record(Table::Meta));
    }
    let schema_major = u16::from_le_bytes(reader.array()?);
    if schema_major != SCHEMA_MAJOR {
        return Err(Error::SchemaMajor(schema_major));
    }
    let schema_minor = u16::from_le_bytes(reader.array()?);
    let engine_version = reader.string("engine version", MAX_ENGINE_VERSION_BYTES)?;
    reader.finish()?;
    Ok(Metadata {
        schema_major,
        schema_minor,
        engine_version,
    })
}

pub(crate) struct Writer(Vec<u8>);

impl Writer {
    pub(crate) fn new() -> Self {
        Self(vec![VERSION])
    }

    pub(crate) fn raw(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
    }

    pub(crate) fn u8(&mut self, value: u8) {
        self.0.push(value);
    }

    pub(crate) fn u32(&mut self, value: u32) {
        self.raw(&value.to_le_bytes());
    }

    pub(crate) fn length(
        &mut self,
        len: usize,
        field: &'static str,
        limit: usize,
    ) -> Result<(), Error> {
        check_length(len, field, limit)?;
        self.u32(u32::try_from(len).map_err(|_| Error::Limit { field, limit })?);
        Ok(())
    }

    pub(crate) fn string(
        &mut self,
        value: &str,
        field: &'static str,
        limit: usize,
    ) -> Result<(), Error> {
        self.length(value.len(), field, limit)?;
        self.raw(value.as_bytes());
        Ok(())
    }

    pub(crate) fn finish(self) -> Vec<u8> {
        self.0
    }
}

pub(crate) struct Reader<'a> {
    table: Table,
    remaining: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(crate) fn new(table: Table, bytes: &'a [u8]) -> Result<Self, Error> {
        table.check_record_size(bytes)?;
        let mut reader = Self {
            table,
            remaining: bytes,
        };
        let version = reader.u8()?;
        if version != VERSION {
            return Err(Error::RecordVersion { table, version });
        }
        Ok(reader)
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], Error> {
        let (head, tail) = self
            .remaining
            .split_at_checked(len)
            .ok_or(Error::Record(self.table))?;
        self.remaining = tail;
        Ok(head)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        self.take(N)?
            .try_into()
            .map_err(|_| Error::Record(self.table))
    }

    pub(crate) fn u8(&mut self) -> Result<u8, Error> {
        Ok(u8::from_le_bytes(self.array()?))
    }

    pub(crate) fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    pub(crate) fn length(&mut self, field: &'static str, limit: usize) -> Result<usize, Error> {
        let len = self.u32()? as usize;
        check_length(len, field, limit)?;
        Ok(len)
    }

    pub(crate) fn string(&mut self, field: &'static str, limit: usize) -> Result<String, Error> {
        let len = self.length(field, limit)?;
        let value = std::str::from_utf8(self.take(len)?).map_err(|_| Error::Record(self.table))?;
        Ok(value.to_owned())
    }

    pub(crate) fn finish(self) -> Result<(), Error> {
        if !self.remaining.is_empty() {
            return Err(Error::Record(self.table));
        }
        Ok(())
    }
}

fn check_length(len: usize, field: &'static str, limit: usize) -> Result<(), Error> {
    if len > limit {
        return Err(Error::Limit { field, limit });
    }
    Ok(())
}
