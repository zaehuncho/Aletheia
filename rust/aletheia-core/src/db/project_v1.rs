//! Same-device round trips for schema 1 projects.
//!
//! Input paths are retained as local records. Both directions operate on
//! project bytes supplied by the caller and never open the recorded paths.

use super::Error;
use super::codec::{Reader, Writer};
use super::schema::{Key, ProgramId, Table};
use super::store::{ReadTxn, Store, WriteTxn};
use crate::project::{
    Bookmark, CallReference, FunctionComment, FunctionName, FunctionSignature, FunctionVisit,
    MAX_PROJECT_BYTES, Project, RecoveredArtifact, SignatureParameter,
};

// Limits of the v1 interchange format, enforced before collecting database records.
const PATH: usize = 32 * 1024;
const NAME: usize = 128;
const COMMENT: usize = 1024;
const TYPE: usize = 16;
const PARAM_NAME: usize = 32;
const PARAMETERS: usize = 16;

#[derive(Debug, thiserror::Error)]
pub enum ProjectError {
    #[error(transparent)]
    Database(#[from] Error),
    #[error("{0}")]
    Invalid(String),
    #[error("no project v1 is stored for {0}")]
    Missing(ProgramId),
    #[error("project v1 export exceeds the {limit}-byte file limit")]
    FileLimit { limit: u64 },
    #[error("cannot encode project v1: {0}")]
    Serialize(#[from] serde_json::Error),
}

#[derive(Clone, Copy)]
struct Section {
    table: Table,
    tag: u8,
    field: &'static str,
    limit: usize,
}

const SAMPLE: Section = section(Table::Local, 0, "sample paths", 1);
const VISITS: Section = section(Table::Local, 1, "function visits", 4096);
const RECOVERED: Section = section(Table::Local, 2, "recovered artifacts", 16);
const NAMES: Section = section(Table::Annotation, 0, "named functions", 4096);
const COMMENTS: Section = section(Table::Annotation, 1, "function comments", 256);
const SIGNATURES: Section = section(Table::Annotation, 2, "function signatures", 256);
const BOOKMARKS: Section = section(Table::Annotation, 3, "bookmarks", 128);
const CALLS: Section = section(Table::XrefFrom, 0, "call references", 8192);
const CALLERS: Section = section(Table::XrefTo, 0, "call references", 8192);

const fn section(table: Table, tag: u8, field: &'static str, limit: usize) -> Section {
    Section {
        table,
        tag,
        field,
        limit,
    }
}

impl Section {
    fn key(self, id: ProgramId, suffix: &[u8]) -> Result<Key, Error> {
        let mut bytes = Vec::from(id.as_bytes().as_slice());
        bytes.push(self.tag);
        bytes.extend_from_slice(suffix);
        Key::new(self.table, &bytes)
    }

    fn put(
        self,
        txn: &mut impl WriteTxn,
        id: ProgramId,
        suffix: &[u8],
        encode: impl FnOnce(&mut Writer) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let mut writer = Writer::new();
        encode(&mut writer)?;
        txn.put(self.key(id, suffix)?, writer.finish())
    }

    fn rows<T>(
        self,
        txn: &impl ReadTxn,
        id: ProgramId,
        mut decode: impl FnMut(&[u8], &mut Reader<'_>) -> Result<T, Error>,
    ) -> Result<Vec<T>, Error> {
        let mut rows = Vec::new();
        let prefix = self.key(id, &[])?;
        txn.scan_prefix(&prefix, |key, bytes| {
            if rows.len() == self.limit {
                return Err(Error::ProjectRows {
                    field: self.field,
                    limit: self.limit,
                });
            }
            let suffix = key
                .bytes()
                .strip_prefix(prefix.bytes())
                .ok_or(Error::Record(self.table))?;
            let mut reader = Reader::new(self.table, bytes)?;
            let row = decode(suffix, &mut reader)?;
            reader.finish()?;
            rows.push(row);
            Ok(())
        })?;
        Ok(rows)
    }
}

/// Replace this program's v1 rows as one revision. Other programs and database
/// rows outside these v1 sections retain their contents.
pub fn import(store: &impl Store, bytes: &[u8]) -> Result<(ProgramId, u64), ProjectError> {
    let project = Project::from_bytes(bytes).map_err(ProjectError::Invalid)?;
    let id = ProgramId::from_hex(&project.sample_sha256)?;
    let key = Key::new(Table::Program, id.as_bytes())?;
    let mut txn = store.write()?;
    for section in [
        SAMPLE, VISITS, RECOVERED, NAMES, COMMENTS, SIGNATURES, BOOKMARKS, CALLS, CALLERS,
    ] {
        txn.remove_prefix(&section.key(id, &[])?)?;
    }

    // A v1 project carries only the pinned identity. The loader will attach format and ISA.
    let mut program = Writer::new();
    program.raw(id.as_bytes());
    txn.put(key, program.finish())?;
    SAMPLE.put(&mut txn, id, &[], |w| {
        w.string(&project.sample_path, "sample path", PATH)
    })?;
    for name in project.function_names {
        NAMES.put(&mut txn, id, &name.rva.to_be_bytes(), |w| {
            w.string(&name.name, "function name", NAME)
        })?;
    }
    for comment in project.function_comments {
        COMMENTS.put(&mut txn, id, &comment.rva.to_be_bytes(), |w| {
            w.string(&comment.text, "comment", COMMENT)
        })?;
    }
    for signature in project.function_signatures {
        SIGNATURES.put(&mut txn, id, &signature.rva.to_be_bytes(), |w| {
            w.string(&signature.return_type, "return type", TYPE)?;
            w.length(
                signature.parameters.len(),
                "signature parameters",
                PARAMETERS,
            )?;
            for parameter in signature.parameters {
                w.string(&parameter.name, "parameter name", PARAM_NAME)?;
                w.string(&parameter.ty, "parameter type", TYPE)?;
            }
            Ok(())
        })?;
    }
    for reference in project.call_references {
        CALLS.put(&mut txn, id, &reference.site_rva.to_be_bytes(), |w| {
            w.u32(reference.target_rva);
            w.u32(reference.context_rva);
            Ok(())
        })?;
        let key = [
            reference.target_rva.to_be_bytes(),
            reference.site_rva.to_be_bytes(),
        ]
        .concat();
        CALLERS.put(&mut txn, id, &key, |w| {
            w.u32(reference.context_rva);
            Ok(())
        })?;
    }
    for visit in project.function_visits {
        VISITS.put(&mut txn, id, &visit.rva.to_be_bytes(), |w| {
            w.u8(u8::from(visit.partial));
            Ok(())
        })?;
    }
    for (index, artifact) in (0u32..).zip(project.recovered_artifacts) {
        RECOVERED.put(&mut txn, id, &index.to_be_bytes(), |w| {
            w.raw(ProgramId::from_hex(&artifact.sha256)?.as_bytes());
            w.string(&artifact.path, "recovered artifact path", PATH)
        })?;
    }
    for (index, bookmark) in (0u32..).zip(project.bookmarks) {
        BOOKMARKS.put(&mut txn, id, &bookmark_key(bookmark), |w| {
            w.u32(index);
            Ok(())
        })?;
    }
    Ok((id, txn.commit()?))
}

/// Write canonical compact JSON from one revision, including that revision's
/// local paths and visits. Portable database interchange uses different rules.
pub fn export(txn: &impl ReadTxn, id: ProgramId) -> Result<Vec<u8>, ProjectError> {
    let path = txn
        .get(&SAMPLE.key(id, &[])?)?
        .ok_or(ProjectError::Missing(id))?;
    let program = txn
        .get(&Key::new(Table::Program, id.as_bytes())?)?
        .ok_or(Error::Record(Table::Program))?;
    let mut identity = Reader::new(Table::Program, &program)?;
    if identity.array::<32>()? != *id.as_bytes() {
        return Err(Error::Record(Table::Program).into());
    }
    identity.finish()?;
    let mut reader = Reader::new(Table::Local, &path)?;
    let mut project = Project::new(reader.string("sample path", PATH)?, id.to_string());
    reader.finish()?;
    project.function_names = NAMES.rows(txn, id, |key, r| {
        Ok(FunctionName {
            rva: address(Table::Annotation, key)?,
            name: r.string("function name", NAME)?,
        })
    })?;
    project.function_comments = COMMENTS.rows(txn, id, |key, r| {
        Ok(FunctionComment {
            rva: address(Table::Annotation, key)?,
            text: r.string("comment", COMMENT)?,
        })
    })?;
    project.function_signatures = SIGNATURES.rows(txn, id, |key, r| {
        let rva = address(Table::Annotation, key)?;
        let return_type = r.string("return type", TYPE)?;
        let count = r.length("signature parameters", PARAMETERS)?;
        let mut parameters = Vec::with_capacity(count);
        for _ in 0..count {
            parameters.push(SignatureParameter {
                name: r.string("parameter name", PARAM_NAME)?,
                ty: r.string("parameter type", TYPE)?,
            });
        }
        Ok(FunctionSignature {
            rva,
            return_type,
            parameters,
        })
    })?;
    project.call_references = CALLS.rows(txn, id, |key, r| {
        Ok(CallReference {
            site_rva: address(Table::XrefFrom, key)?,
            target_rva: r.u32()?,
            context_rva: r.u32()?,
        })
    })?;
    project.function_visits = VISITS.rows(txn, id, |key, r| {
        let partial = match r.u8()? {
            0 => false,
            1 => true,
            _ => return Err(Error::Record(Table::Local)),
        };
        Ok(FunctionVisit {
            rva: address(Table::Local, key)?,
            partial,
        })
    })?;
    project.recovered_artifacts = RECOVERED.rows(txn, id, |key, r| {
        address(Table::Local, key)?;
        Ok(RecoveredArtifact {
            sha256: ProgramId::from_bytes(r.array()?).to_string(),
            path: r.string("recovered artifact path", PATH)?,
        })
    })?;
    let mut bookmarks = BOOKMARKS.rows(txn, id, |key, r| Ok((r.u32()?, decode_bookmark(key)?)))?;
    bookmarks.sort_unstable_by_key(|(index, _)| *index);
    if bookmarks.windows(2).any(|pair| pair[0].0 == pair[1].0) {
        return Err(Error::Record(Table::Annotation).into());
    }
    project.bookmarks = bookmarks
        .into_iter()
        .map(|(_, bookmark)| bookmark)
        .collect();
    project.validate().map_err(ProjectError::Invalid)?;
    let bytes = serde_json::to_vec(&project)?;
    if bytes.len() as u64 > MAX_PROJECT_BYTES {
        return Err(ProjectError::FileLimit {
            limit: MAX_PROJECT_BYTES,
        });
    }
    Ok(bytes)
}

fn address(table: Table, bytes: &[u8]) -> Result<u32, Error> {
    let bytes = bytes.try_into().map_err(|_| Error::Record(table))?;
    Ok(u32::from_be_bytes(bytes))
}

fn bookmark_key(bookmark: Bookmark) -> Vec<u8> {
    let (kind, address, context) = match bookmark {
        Bookmark::Code {
            entry_rva,
            instruction_rva: None,
        } => (0, entry_rva, None),
        Bookmark::Code {
            entry_rva,
            instruction_rva: Some(instruction),
        } => (1, instruction, Some(entry_rva)),
        Bookmark::Hex { file_offset } => (2, file_offset, None),
    };
    let mut key = vec![kind];
    key.extend_from_slice(&address.to_be_bytes());
    if let Some(entry) = context {
        key.extend_from_slice(&entry.to_be_bytes());
    }
    key
}

fn decode_bookmark(key: &[u8]) -> Result<Bookmark, Error> {
    let table = Table::Annotation;
    let (kind, location) = key.split_first().ok_or(Error::Record(table))?;
    match kind {
        0 => Ok(Bookmark::Code {
            entry_rva: address(table, location)?,
            instruction_rva: None,
        }),
        1 => {
            let (instruction, entry) = location.split_at_checked(4).ok_or(Error::Record(table))?;
            Ok(Bookmark::Code {
                entry_rva: address(table, entry)?,
                instruction_rva: Some(address(table, instruction)?),
            })
        }
        2 => Ok(Bookmark::Hex {
            file_offset: address(table, location)?,
        }),
        _ => Err(Error::Record(table)),
    }
}
