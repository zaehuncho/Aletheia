//! Streaming `.altrace` v1 writer (T08 §4.3).
//!
//! Records are buffered per chunk kind. A buffer becomes a chunk when the
//! next record would take it past [`CHUNK_TARGET_BYTES`], on [`Writer::flush`],
//! and on [`Writer::finish`], which emits the remaining buffers in
//! [`Tag::DATA`] order and then `END `. The output is a deterministic function
//! of the records and the order they were pushed in.
//!
//! The writer enforces [`Limits`] on its own. A record over a count, file,
//! chunk or decoded-memory budget is dropped, the call returns
//! [`WriteError::Limit`], and the drop is added to the coverage statement at
//! `finish`. The chunk budget keeps one chunk for each open buffer and one for
//! `END `, so `flush` and `finish` never pass it. A record that fails a field
//! check is rejected with [`WriteError::Field`] and not counted. The writer
//! writes schema 1.0 and refuses a header that names another.

use super::coverage::{CoverageRecord, CoverageStatement, DropCount, End, Totals};
use super::event::{
    Event, Instrumentation, Module, Record, RecordedDiagnostic, Step, Tagged, Thread,
};
use super::format::{
    CHUNK_HEADER_BYTES, CHUNK_TARGET_BYTES, FieldError, Header, LimitKind, Limits, MAGIC,
    MAX_END_BYTES, MAX_HEADER_BYTES, Schema, Sha256Digest, Tag, blob_decoded_bytes, chunk_crc,
    decoded_bytes,
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::Write;

/// Bytes kept free for the `END ` chunk when checking the file budget.
const END_RESERVE: u64 = CHUNK_HEADER_BYTES as u64 + MAX_END_BYTES as u64;

#[derive(Debug, thiserror::Error)]
pub enum WriteError {
    #[error("trace output failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("the {what} limit of {limit} was reached; the record was dropped and counted")]
    Limit { what: LimitKind, limit: u64 },
    #[error("record rejected: {0}")]
    Field(#[from] FieldError),
    #[error("record rejected: {0}")]
    Invalid(&'static str),
    #[error("record could not be encoded: {0}")]
    Json(#[from] serde_json::Error),
    #[error("the writer failed earlier and accepts no more records")]
    Poisoned,
}

pub struct Writer<W: Write> {
    out: W,
    limits: Limits,
    digest: Sha256,
    written: u64,
    pending: [Vec<u8>; 8],
    totals: Totals,
    module_indices: BTreeSet<u16>,
    last_coverage: Option<(u16, u32)>,
    blob_digests: HashSet<Sha256Digest>,
    blob_total: u64,
    /// Chunks written so far.
    chunks: usize,
    /// The reader's decoded measure of every record written.
    decoded: u64,
    drops: BTreeMap<LimitKind, u64>,
    poisoned: bool,
}

const MODS: usize = 0;
const THRD: usize = 1;
const EVNT: usize = 2;
const COVR: usize = 3;
const STEP: usize = 4;
const BLOB: usize = 5;
const INST: usize = 6;
const DIAG: usize = 7;

impl<W: Write> Writer<W> {
    /// Writes the magic and header. Limits above [`Limits::HARD`] are clamped.
    pub fn new(mut out: W, header: &Header, limits: Limits) -> Result<Self, WriteError> {
        let limits = limits.clamped();
        if header.schema != Schema::V1 {
            return Err(WriteError::Invalid(
                "the writer writes schema 1.0; the header names another",
            ));
        }
        header.validate(&limits)?;
        if limits.chunks == 0 {
            return Err(WriteError::Limit {
                what: LimitKind::Chunks,
                limit: 0,
            });
        }
        let json = serde_json::to_vec(header)?;
        if json.len() > MAX_HEADER_BYTES {
            return Err(WriteError::Limit {
                what: LimitKind::HeaderBytes,
                limit: MAX_HEADER_BYTES as u64,
            });
        }
        let preamble_len = (MAGIC.len() + 4 + json.len()) as u64;
        if preamble_len + END_RESERVE > limits.file_bytes {
            return Err(WriteError::Limit {
                what: LimitKind::FileBytes,
                limit: limits.file_bytes,
            });
        }
        let mut digest = Sha256::new();
        for part in [&MAGIC[..], &(json.len() as u32).to_le_bytes(), &json] {
            out.write_all(part)?;
            digest.update(part);
        }
        Ok(Self {
            out,
            limits,
            digest,
            written: preamble_len,
            pending: Default::default(),
            totals: Totals::default(),
            module_indices: BTreeSet::new(),
            last_coverage: None,
            blob_digests: HashSet::new(),
            blob_total: 0,
            chunks: 0,
            decoded: 0,
            drops: BTreeMap::new(),
            poisoned: false,
        })
    }

    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    pub fn module(&mut self, module: &Module) -> Result<(), WriteError> {
        self.ready()?;
        if self.module_indices.contains(&module.index) {
            return Err(WriteError::Invalid("module index already written"));
        }
        let line = self.json_line(module)?;
        self.admit(self.totals.modules, LimitKind::Modules)?;
        self.store(MODS, &line, decoded_bytes(module))?;
        self.module_indices.insert(module.index);
        self.totals.modules += 1;
        Ok(())
    }

    pub fn thread(&mut self, thread: &Thread) -> Result<(), WriteError> {
        self.ready()?;
        let line = self.json_line(thread)?;
        self.admit(self.totals.threads, LimitKind::Threads)?;
        self.store(THRD, &line, decoded_bytes(thread))?;
        self.totals.threads += 1;
        Ok(())
    }

    pub fn event(&mut self, event: &Event) -> Result<(), WriteError> {
        self.ready()?;
        let line = self.tagged_line(event)?;
        self.admit(self.totals.events, LimitKind::Events)?;
        self.store(EVNT, &line, decoded_bytes(event))?;
        self.totals.events += 1;
        Ok(())
    }

    /// Records must be pushed strictly ascending by `(module, rva)`.
    pub fn coverage(&mut self, record: CoverageRecord) -> Result<(), WriteError> {
        self.ready()?;
        record.validate()?;
        if self.last_coverage.is_some_and(|last| last >= record.key()) {
            return Err(WriteError::Invalid(
                "coverage records must be strictly ascending by (module, rva)",
            ));
        }
        let mut bytes = Vec::with_capacity(12);
        record.encode(&mut bytes);
        self.admit(self.totals.coverage, LimitKind::CoverageRecords)?;
        self.store(COVR, &bytes, decoded_bytes(&record))?;
        self.last_coverage = Some(record.key());
        self.totals.coverage += 1;
        Ok(())
    }

    pub fn step(&mut self, step: &Step) -> Result<(), WriteError> {
        self.ready()?;
        let mut bytes = Vec::new();
        step.encode(&mut bytes)?;
        self.admit(self.totals.steps, LimitKind::StepRecords)?;
        self.store(STEP, &bytes, decoded_bytes(step))?;
        self.totals.steps += 1;
        Ok(())
    }

    /// Stores `bytes` once under its SHA-256 and returns the digest; writing
    /// the same bytes again writes nothing.
    pub fn blob(&mut self, bytes: &[u8]) -> Result<Sha256Digest, WriteError> {
        self.ready()?;
        if bytes.len() > self.limits.blob_bytes {
            return Err(FieldError::TooLong {
                field: "blob",
                len: bytes.len(),
                limit: self.limits.blob_bytes,
            }
            .into());
        }
        let digest = Sha256Digest::of(bytes);
        if self.blob_digests.contains(&digest) {
            return Ok(digest);
        }
        self.admit(self.totals.blobs, LimitKind::Blobs)?;
        if self.blob_total + bytes.len() as u64 > self.limits.blob_total_bytes {
            return Err(self.dropped(LimitKind::BlobTotalBytes));
        }
        let mut record = Vec::with_capacity(36 + bytes.len());
        record.extend_from_slice(&digest.0);
        record.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        record.extend_from_slice(bytes);
        self.store(BLOB, &record, blob_decoded_bytes(bytes.len()))?;
        self.blob_digests.insert(digest);
        self.blob_total += bytes.len() as u64;
        self.totals.blobs += 1;
        Ok(digest)
    }

    pub fn instrumentation(&mut self, record: &Instrumentation) -> Result<(), WriteError> {
        self.ready()?;
        let line = self.tagged_line(record)?;
        self.admit(
            self.totals.instrumentation,
            LimitKind::InstrumentationRecords,
        )?;
        self.store(INST, &line, decoded_bytes(record))?;
        self.totals.instrumentation += 1;
        Ok(())
    }

    pub fn diagnostic(&mut self, record: &RecordedDiagnostic) -> Result<(), WriteError> {
        self.ready()?;
        let line = self.tagged_line(record)?;
        self.admit(self.totals.diagnostics, LimitKind::DiagnosticRecords)?;
        self.store(DIAG, &line, decoded_bytes(record))?;
        self.totals.diagnostics += 1;
        Ok(())
    }

    /// Emits every pending buffer as a chunk, in [`Tag::DATA`] order, so the
    /// bytes written so far read back as a truncated trace holding every
    /// record pushed.
    pub fn flush(&mut self) -> Result<(), WriteError> {
        self.ready()?;
        for slot in 0..self.pending.len() {
            self.flush_slot(slot)?;
        }
        self.out.flush()?;
        Ok(())
    }

    /// Writes the remaining chunks and `END `, adding the writer's own drops
    /// to `statement`, and returns the output.
    pub fn finish(mut self, mut statement: CoverageStatement) -> Result<W, WriteError> {
        self.ready()?;
        for (what, count) in &self.drops {
            statement.drops.push(DropCount {
                what: what.as_str().to_owned(),
                count: *count,
                reason: "writer limit".to_owned(),
            });
        }
        statement.validate(&self.limits)?;
        for slot in 0..self.pending.len() {
            self.flush_slot(slot)?;
        }
        let end = End {
            totals: self.totals,
            statement,
            sha256: Sha256Digest(self.digest.clone().finalize().into()),
        };
        let json = serde_json::to_vec(&end)?;
        if json.len() > MAX_END_BYTES as usize {
            return Err(WriteError::Limit {
                what: LimitKind::EndBytes,
                limit: u64::from(MAX_END_BYTES),
            });
        }
        self.write_chunk(Tag::END, &json)?;
        self.out.flush()?;
        Ok(self.out)
    }

    fn ready(&self) -> Result<(), WriteError> {
        if self.poisoned {
            Err(WriteError::Poisoned)
        } else {
            Ok(())
        }
    }

    fn json_line<T: Record>(&self, record: &T) -> Result<Vec<u8>, WriteError> {
        record.validate(&self.limits)?;
        let mut line = serde_json::to_vec(record)?;
        if line.len() > self.limits.record_bytes {
            return Err(FieldError::TooLong {
                field: "record",
                len: line.len(),
                limit: self.limits.record_bytes,
            }
            .into());
        }
        line.push(b'\n');
        Ok(line)
    }

    fn tagged_line<T: Tagged>(&self, record: &T) -> Result<Vec<u8>, WriteError> {
        if record.is_unknown() {
            return Err(WriteError::Invalid(
                "a record of unknown kind has lost its fields and cannot be written",
            ));
        }
        self.json_line(record)
    }

    /// Checks a count budget.
    fn admit(&mut self, count: u64, kind: LimitKind) -> Result<(), WriteError> {
        if count >= self.limits.value(kind) {
            return Err(self.dropped(kind));
        }
        Ok(())
    }

    fn dropped(&mut self, kind: LimitKind) -> WriteError {
        *self.drops.entry(kind).or_default() += 1;
        WriteError::Limit {
            what: kind,
            limit: self.limits.value(kind),
        }
    }

    /// Checks the decoded-memory budget, then pushes; the record is charged
    /// only once it is buffered.
    fn store(&mut self, slot: usize, record: &[u8], cost: u64) -> Result<(), WriteError> {
        let decoded = self.decoded.saturating_add(cost);
        if decoded > self.limits.decoded_bytes {
            return Err(self.dropped(LimitKind::DecodedBytes));
        }
        self.push(slot, record)?;
        self.decoded = decoded;
        Ok(())
    }

    fn push(&mut self, slot: usize, record: &[u8]) -> Result<(), WriteError> {
        let splits = !self.pending[slot].is_empty()
            && self.pending[slot].len() + record.len() > CHUNK_TARGET_BYTES;
        let pending: u64 = self
            .pending
            .iter()
            .filter(|buffer| !buffer.is_empty())
            .map(|buffer| (buffer.len() + CHUNK_HEADER_BYTES) as u64)
            .sum();
        let new_chunk = if self.pending[slot].is_empty() || splits {
            CHUNK_HEADER_BYTES as u64
        } else {
            0
        };
        let projected = self.written + pending + record.len() as u64 + new_chunk + END_RESERVE;
        if projected > self.limits.file_bytes {
            return Err(self.dropped(LimitKind::FileBytes));
        }
        // Chunks after this push: those written, a split, one per open buffer
        // (this one included), and `END `.
        let open = self
            .pending
            .iter()
            .enumerate()
            .filter(|(index, buffer)| *index == slot || !buffer.is_empty())
            .count();
        if self.chunks + usize::from(splits) + open + 1 > self.limits.chunks {
            return Err(self.dropped(LimitKind::Chunks));
        }
        if splits {
            self.flush_slot(slot)?;
        }
        self.pending[slot].extend_from_slice(record);
        Ok(())
    }

    fn flush_slot(&mut self, slot: usize) -> Result<(), WriteError> {
        if self.pending[slot].is_empty() {
            return Ok(());
        }
        let payload = std::mem::take(&mut self.pending[slot]);
        self.write_chunk(Tag::DATA[slot], &payload)
    }

    fn write_chunk(&mut self, tag: Tag, payload: &[u8]) -> Result<(), WriteError> {
        let flags = tag.v1_flags();
        let mut head = [0u8; CHUNK_HEADER_BYTES];
        head[..4].copy_from_slice(&tag.0);
        head[4..8].copy_from_slice(&flags.to_le_bytes());
        head[8..12].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        head[12..].copy_from_slice(&chunk_crc(tag, flags, payload).to_le_bytes());
        let result = self
            .out
            .write_all(&head)
            .and_then(|()| self.out.write_all(payload));
        if let Err(error) = result {
            self.poisoned = true;
            return Err(error.into());
        }
        self.digest.update(head);
        self.digest.update(payload);
        self.written += (head.len() + payload.len()) as u64;
        self.chunks += 1;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cancellation::Cancellation;
    use crate::trace::event::{ApiArg, ApiRef, EventKind, Loc};
    use crate::trace::format::{Backend, Producer, Subject};
    use crate::trace::reader::{Completeness, ReadDiagnostic, Reader};

    fn header() -> Header {
        Header::new(
            Producer {
                name: "writer-test".to_owned(),
                version: "0".to_owned(),
                backend: Backend::DebugApi,
            },
            Subject::default(),
        )
    }

    fn event(seq: u64) -> Event {
        Event {
            seq,
            tid: Some(1),
            kind: EventKind::ModuleLoad { module: 0 },
        }
    }

    fn module(index: u16) -> Module {
        Module {
            index,
            base: 0x1000_0000 + u64::from(index) * 0x10000,
            size: 0x1000,
            path: None,
            timestamp: None,
            size_of_image: None,
            checksum: None,
            header_sha256: None,
            file_sha256: None,
            evidence: vec![],
        }
    }

    fn read(bytes: &[u8], limits: Limits) -> crate::trace::reader::Trace {
        Reader::open(bytes, limits, Cancellation::NEVER).unwrap()
    }

    fn drop_of<'a>(trace: &'a crate::trace::reader::Trace, what: &str) -> Option<&'a DropCount> {
        trace
            .statement()
            .and_then(|statement| statement.drops.iter().find(|drop| drop.what == what))
    }

    #[test]
    fn count_budgets_drop_and_are_stated() {
        let limits = Limits {
            modules: 2,
            threads: 1,
            events: 3,
            coverage_records: 1,
            step_records: 1,
            instrumentation_records: 1,
            diagnostic_records: 1,
            blobs: 1,
            ..Limits::default()
        };
        let mut writer = Writer::new(Vec::new(), &header(), limits).unwrap();
        for index in 0..4 {
            let result = writer.module(&module(index));
            assert_eq!(result.is_ok(), index < 2, "module {index}");
        }
        let thread = Thread {
            tid: 1,
            start: None,
            teb: None,
            created_seq: None,
            exited_seq: None,
        };
        writer.thread(&thread).unwrap();
        assert!(matches!(
            writer.thread(&Thread {
                tid: 2,
                ..thread.clone()
            }),
            Err(WriteError::Limit {
                what: LimitKind::Threads,
                limit: 1
            })
        ));
        for seq in 0..5 {
            let result = writer.event(&event(seq));
            assert_eq!(result.is_ok(), seq < 3, "event {seq}");
        }
        let record = CoverageRecord {
            module: 0,
            rva: 0x1000,
            size: 4,
            hits: 1,
        };
        writer.coverage(record).unwrap();
        assert!(matches!(
            writer.coverage(CoverageRecord {
                rva: 0x2000,
                ..record
            }),
            Err(WriteError::Limit {
                what: LimitKind::CoverageRecords,
                ..
            })
        ));
        writer.blob(b"one").unwrap();
        writer.blob(b"one").unwrap();
        assert!(matches!(
            writer.blob(b"two"),
            Err(WriteError::Limit {
                what: LimitKind::Blobs,
                ..
            })
        ));
        let bytes = writer.finish(CoverageStatement::default()).unwrap();

        let trace = read(&bytes, Limits::default());
        assert_eq!(trace.completeness(), &Completeness::Complete);
        assert_eq!(trace.modules().len(), 2);
        assert_eq!(trace.threads().len(), 1);
        assert_eq!(trace.events().len(), 3);
        assert_eq!(trace.coverage_records().len(), 1);
        assert_eq!(trace.blobs().count(), 1);
        assert_eq!(drop_of(&trace, "modules").map(|d| d.count), Some(2));
        assert_eq!(drop_of(&trace, "threads").map(|d| d.count), Some(1));
        assert_eq!(drop_of(&trace, "events").map(|d| d.count), Some(2));
        assert_eq!(
            drop_of(&trace, "coverage_records").map(|d| d.count),
            Some(1)
        );
        assert_eq!(drop_of(&trace, "blobs").map(|d| d.count), Some(1));
        assert_eq!(drop_of(&trace, "steps"), None);
        assert_eq!(trace.end().unwrap().totals.events, 3);
    }

    #[test]
    fn step_inst_and_diag_budgets_drop() {
        use crate::trace::event::{DiagnosticKind, InstrumentationKind, RegWrite, reg};
        let limits = Limits {
            step_records: 1,
            instrumentation_records: 1,
            diagnostic_records: 1,
            ..Limits::default()
        };
        let mut writer = Writer::new(Vec::new(), &header(), limits).unwrap();
        let step = Step {
            seq: 1,
            tid: 1,
            va: 0x1000,
            insn: vec![0x90],
            reg_writes: vec![RegWrite {
                reg: reg::RIP,
                value: 0x1001u64.to_le_bytes().to_vec(),
            }],
            mem: vec![],
        };
        writer.step(&step).unwrap();
        assert!(matches!(
            writer.step(&step),
            Err(WriteError::Limit {
                what: LimitKind::StepRecords,
                ..
            })
        ));
        let inst = Instrumentation {
            seq: 1,
            tid: None,
            kind: InstrumentationKind::PageProtection {
                base: 0x1000,
                size: 0x1000,
                old: 0x20,
                new: 0x04,
            },
        };
        writer.instrumentation(&inst).unwrap();
        assert!(writer.instrumentation(&inst).is_err());
        let diag = RecordedDiagnostic {
            seq: None,
            tid: None,
            kind: DiagnosticKind::LostEvents {
                count: 1,
                reason: "test".to_owned(),
            },
        };
        writer.diagnostic(&diag).unwrap();
        assert!(writer.diagnostic(&diag).is_err());
        let trace = read(
            &writer.finish(CoverageStatement::default()).unwrap(),
            Limits::default(),
        );
        assert_eq!(trace.steps(), [step]);
        assert_eq!(trace.instrumentation().len(), 1);
        assert_eq!(trace.recorded_diagnostics().len(), 1);
        for what in [
            "step_records",
            "instrumentation_records",
            "diagnostic_records",
        ] {
            assert_eq!(drop_of(&trace, what).map(|d| d.count), Some(1), "{what}");
        }
    }

    #[test]
    fn byte_budgets_are_enforced() {
        let mut writer = Writer::new(Vec::new(), &header(), Limits::default()).unwrap();
        assert!(matches!(
            writer.blob(&[0; 4097]),
            Err(WriteError::Field(FieldError::TooLong { field: "blob", .. }))
        ));
        writer.blob(&[0; 4096]).unwrap();

        let limits = Limits {
            blob_total_bytes: 10,
            ..Limits::default()
        };
        let mut writer = Writer::new(Vec::new(), &header(), limits).unwrap();
        writer.blob(&[1; 6]).unwrap();
        assert!(matches!(
            writer.blob(&[2; 6]),
            Err(WriteError::Limit {
                what: LimitKind::BlobTotalBytes,
                limit: 10
            })
        ));
        writer.blob(&[3; 4]).unwrap();

        let huge = Event {
            seq: 1,
            tid: None,
            kind: EventKind::ApiCall {
                call_id: 1,
                parent_call_id: None,
                api: ApiRef {
                    library: "a".to_owned(),
                    symbol: "b".to_owned(),
                },
                args: (0..60)
                    .map(|n| ApiArg {
                        name: "n".repeat(500),
                        ty: format!("t{n}"),
                        raw: 0,
                        decoded: Some("d".repeat(600)),
                        blob: None,
                        size: None,
                        handle_of: None,
                    })
                    .collect(),
                caller: Loc::va(0),
            },
        };
        assert!(matches!(
            writer.event(&huge),
            Err(WriteError::Field(FieldError::TooLong {
                field: "record",
                ..
            }))
        ));
        let mut header = header();
        header.producer.name = "p".repeat(521);
        assert!(matches!(
            Writer::new(Vec::new(), &header, Limits::default()),
            Err(WriteError::Field(FieldError::TooLong {
                field: "producer.name",
                ..
            }))
        ));
    }

    #[test]
    fn an_oversize_statement_is_refused() {
        let writer = Writer::new(Vec::new(), &header(), Limits::default()).unwrap();
        let statement = CoverageStatement {
            notes: vec!["n".repeat(100); 4096],
            ..CoverageStatement::default()
        };
        assert!(matches!(
            writer.finish(statement),
            Err(WriteError::Limit {
                what: LimitKind::EndBytes,
                limit: 262_144
            })
        ));
        let writer = Writer::new(Vec::new(), &header(), Limits::default()).unwrap();
        let statement = CoverageStatement {
            notes: vec!["n".to_owned(); 4097],
            ..CoverageStatement::default()
        };
        assert!(matches!(
            writer.finish(statement),
            Err(WriteError::Field(FieldError::TooMany {
                field: "statement.notes",
                ..
            }))
        ));
    }

    #[test]
    fn file_budget_keeps_room_for_end() {
        let base = Writer::new(Vec::new(), &header(), Limits::default())
            .unwrap()
            .written;
        let line_len = serde_json::to_vec(&event(0)).unwrap().len() as u64 + 1;
        // Room for the chunk header plus exactly three event lines.
        let limits = Limits {
            file_bytes: base + END_RESERVE + CHUNK_HEADER_BYTES as u64 + 3 * line_len,
            ..Limits::default()
        };
        let mut writer = Writer::new(Vec::new(), &header(), limits).unwrap();
        for seq in 0..3 {
            writer.event(&event(seq)).unwrap();
        }
        assert!(matches!(
            writer.event(&event(3)),
            Err(WriteError::Limit {
                what: LimitKind::FileBytes,
                ..
            })
        ));
        let bytes = writer.finish(CoverageStatement::default()).unwrap();
        assert!(bytes.len() as u64 <= limits.file_bytes);
        let trace = read(&bytes, limits);
        assert_eq!(trace.events().len(), 3);
        assert_eq!(drop_of(&trace, "file_bytes").map(|d| d.count), Some(1));

        let tiny = Limits {
            file_bytes: base,
            ..Limits::default()
        };
        assert!(matches!(
            Writer::new(Vec::new(), &header(), tiny),
            Err(WriteError::Limit {
                what: LimitKind::FileBytes,
                ..
            })
        ));
    }

    #[test]
    fn invalid_records_are_rejected() {
        let mut writer = Writer::new(Vec::new(), &header(), Limits::default()).unwrap();
        writer.module(&module(1)).unwrap();
        assert!(matches!(
            writer.module(&module(1)),
            Err(WriteError::Invalid(_))
        ));
        let record = CoverageRecord {
            module: 0,
            rva: 0x10,
            size: 1,
            hits: 1,
        };
        writer.coverage(record).unwrap();
        assert!(matches!(
            writer.coverage(record),
            Err(WriteError::Invalid(_))
        ));
        assert!(matches!(
            writer.coverage(CoverageRecord { rva: 0x8, ..record }),
            Err(WriteError::Invalid(_))
        ));
        assert!(matches!(
            writer.coverage(CoverageRecord {
                rva: 0x20,
                hits: 0,
                ..record
            }),
            Err(WriteError::Field(_))
        ));
        writer
            .coverage(CoverageRecord {
                module: 1,
                rva: 0,
                ..record
            })
            .unwrap();
        let unknown = Event {
            seq: 1,
            tid: None,
            kind: EventKind::Unknown {
                kind: "Future".to_owned(),
            },
        };
        assert!(matches!(
            writer.event(&unknown),
            Err(WriteError::Invalid(_))
        ));
        let trace = read(
            &writer.finish(CoverageStatement::default()).unwrap(),
            Limits::default(),
        );
        assert_eq!(trace.coverage_records().len(), 2);
        assert!(trace.statement().unwrap().drops.is_empty());
    }

    #[test]
    fn large_streams_split_into_bounded_chunks() {
        let mut writer = Writer::new(Vec::new(), &header(), Limits::default()).unwrap();
        let count = 40_000u64;
        for seq in 0..count {
            writer.event(&event(seq)).unwrap();
        }
        let bytes = writer.finish(CoverageStatement::default()).unwrap();
        let trace = read(&bytes, Limits::default());
        assert_eq!(trace.completeness(), &Completeness::Complete);
        assert_eq!(trace.events().len() as u64, count);
        assert!(
            trace
                .events()
                .iter()
                .enumerate()
                .all(|(n, e)| e.seq == n as u64)
        );
        let event_chunks: Vec<_> = trace
            .chunks()
            .iter()
            .filter(|c| c.tag == Tag::EVNT)
            .collect();
        assert!(event_chunks.len() >= 2, "{} chunks", event_chunks.len());
        assert!(
            event_chunks
                .iter()
                .all(|c| c.len as usize <= CHUNK_TARGET_BYTES)
        );
    }

    #[test]
    fn flush_leaves_a_readable_prefix() {
        let mut writer = Writer::new(Vec::new(), &header(), Limits::default()).unwrap();
        writer.module(&module(0)).unwrap();
        writer.event(&event(1)).unwrap();
        writer.flush().unwrap();
        let prefix = writer.out.clone();
        let trace = read(&prefix, Limits::default());
        assert_eq!(
            trace.completeness(),
            &Completeness::Truncated {
                last_good_chunk: Some(1)
            }
        );
        assert_eq!(trace.modules().len(), 1);
        assert_eq!(trace.events().len(), 1);
        assert!(trace.statement().is_none());
        assert!(
            !trace
                .diagnostics()
                .iter()
                .any(|d| matches!(d, ReadDiagnostic::MalformedRecord { .. }))
        );
    }

    fn thread(tid: u32) -> Thread {
        Thread {
            tid,
            start: None,
            teb: None,
            created_seq: None,
            exited_seq: None,
        }
    }

    fn limit_reached(trace: &crate::trace::reader::Trace) -> usize {
        trace
            .diagnostics()
            .iter()
            .filter(|d| matches!(d, ReadDiagnostic::LimitReached { .. }))
            .count()
    }

    #[test]
    fn the_chunk_budget_keeps_room_for_open_buffers_and_end() {
        let limits = Limits {
            chunks: 3,
            ..Limits::default()
        };
        let mut writer = Writer::new(Vec::new(), &header(), limits).unwrap();
        writer.module(&module(0)).unwrap(); // MODS open, END: 2
        writer.event(&event(1)).unwrap(); // MODS, EVNT open, END: 3
        writer.event(&event(2)).unwrap(); // same buffer, no new chunk
        assert!(matches!(
            writer.thread(&thread(1)),
            Err(WriteError::Limit {
                what: LimitKind::Chunks,
                limit: 3
            })
        ));
        writer.flush().unwrap(); // MODS, EVNT written, END: 3
        assert_eq!(writer.chunks, 2);
        assert!(matches!(
            writer.event(&event(3)),
            Err(WriteError::Limit {
                what: LimitKind::Chunks,
                ..
            })
        ));
        let bytes = writer.finish(CoverageStatement::default()).unwrap();
        let trace = read(&bytes, limits);
        assert!(trace.is_complete());
        assert_eq!(trace.chunks().len(), 3);
        assert_eq!((trace.modules().len(), trace.events().len()), (1, 2));
        assert!(trace.threads().is_empty());
        assert_eq!(limit_reached(&trace), 0);
        assert_eq!(drop_of(&trace, "chunks").map(|d| d.count), Some(2));

        // A split that would pass the budget drops the record instead.
        let limits = Limits {
            chunks: 2,
            ..Limits::default()
        };
        let mut writer = Writer::new(Vec::new(), &header(), limits).unwrap();
        let (mut kept, mut refused) = (0u64, 0u64);
        for seq in 0..40_000 {
            match writer.event(&event(seq)) {
                Ok(()) => kept += 1,
                Err(WriteError::Limit {
                    what: LimitKind::Chunks,
                    ..
                }) => refused += 1,
                Err(other) => panic!("{other}"),
            }
        }
        assert!(
            kept > 10_000 && refused > 0,
            "{kept} kept, {refused} refused"
        );
        let bytes = writer.finish(CoverageStatement::default()).unwrap();
        let trace = read(&bytes, limits);
        assert!(trace.is_complete());
        assert_eq!(trace.chunks().len(), 2);
        assert_eq!(trace.events().len() as u64, kept);
        assert_eq!(limit_reached(&trace), 0);

        assert!(matches!(
            Writer::new(
                Vec::new(),
                &header(),
                Limits {
                    chunks: 0,
                    ..Limits::default()
                }
            ),
            Err(WriteError::Limit {
                what: LimitKind::Chunks,
                limit: 0
            })
        ));
    }

    #[test]
    fn the_decoded_budget_matches_the_reader() {
        // A ModuleLoad event owns nothing outside its inline size.
        let per_event = std::mem::size_of::<Event>() as u64;
        let limits = Limits {
            decoded_bytes: 3 * per_event,
            ..Limits::default()
        };
        let mut writer = Writer::new(Vec::new(), &header(), limits).unwrap();
        for seq in 0..3 {
            writer.event(&event(seq)).unwrap();
        }
        assert!(matches!(
            writer.event(&event(3)),
            Err(WriteError::Limit {
                what: LimitKind::DecodedBytes,
                limit
            }) if limit == 3 * per_event
        ));
        assert!(matches!(
            writer.blob(b"12345678"),
            Err(WriteError::Limit {
                what: LimitKind::DecodedBytes,
                ..
            })
        ));
        let bytes = writer.finish(CoverageStatement::default()).unwrap();
        let trace = read(&bytes, limits);
        assert!(trace.is_complete());
        assert!(trace.diagnostics().is_empty(), "{:?}", trace.diagnostics());
        assert_eq!(trace.events().len(), 3);
        assert_eq!(trace.decoded_bytes(), 3 * per_event);
        assert_eq!(drop_of(&trace, "decoded_bytes").map(|d| d.count), Some(2));

        // A record refused for another budget is not charged: the module fits
        // the decoded budget but not the chunk budget, and the second event
        // fits only if the module was not charged.
        let per_module = std::mem::size_of::<Module>() as u64;
        let limits = Limits {
            chunks: 2,
            decoded_bytes: 2 * per_event + per_module - 1,
            ..Limits::default()
        };
        let mut writer = Writer::new(Vec::new(), &header(), limits).unwrap();
        writer.event(&event(0)).unwrap();
        assert!(matches!(
            writer.module(&module(0)),
            Err(WriteError::Limit {
                what: LimitKind::Chunks,
                ..
            })
        ));
        writer.event(&event(1)).unwrap();
        let trace = read(
            &writer.finish(CoverageStatement::default()).unwrap(),
            limits,
        );
        assert_eq!(trace.events().len(), 2);
        assert!(trace.modules().is_empty());
    }

    #[test]
    fn the_writer_refuses_another_schema() {
        use crate::trace::format::Schema;
        for (major, minor) in [(2, 0), (1, 1), (0, 0)] {
            let mut header = header();
            header.schema = Schema { major, minor };
            assert!(
                matches!(
                    Writer::new(Vec::new(), &header, Limits::default()),
                    Err(WriteError::Invalid(_))
                ),
                "{major}.{minor}"
            );
        }
    }

    struct FailAfter(usize);

    impl Write for FailAfter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if self.0 < buf.len() {
                return Err(std::io::Error::other("disk full"));
            }
            self.0 -= buf.len();
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn an_io_failure_poisons_the_writer() {
        let mut writer = Writer::new(FailAfter(4096), &header(), Limits::default()).unwrap();
        writer.event(&event(1)).unwrap();
        writer.blob(&[9; 4096]).unwrap();
        assert!(matches!(writer.flush(), Err(WriteError::Io(_))));
        assert!(matches!(writer.event(&event(2)), Err(WriteError::Poisoned)));
        assert!(matches!(
            writer.finish(CoverageStatement::default()),
            Err(WriteError::Poisoned)
        ));
    }
}
