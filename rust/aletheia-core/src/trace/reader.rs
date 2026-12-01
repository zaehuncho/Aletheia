//! Bounded `.altrace` v1 reader (T08 §4.3, §4.12).
//!
//! Every byte is hostile input. The reader takes its budgets from the caller's
//! [`Limits`], never from the header (master plan C9). [`Reader`] streams the
//! file chunk by chunk; [`Reader::open`] collects a whole [`Trace`].
//!
//! A missing or damaged header is an error. Damage after the header is not:
//! the trace keeps every record of the chunks before the damage and states
//! why it stopped in [`Completeness`]. Without `END ` the trace is
//! `Truncated { last_good_chunk }`; a CRC mismatch, an oversize length, an
//! unknown critical tag, reserved flags or a bad `END ` give `Corrupt` with a
//! typed [`ChunkError`]. A malformed record inside a chunk whose CRC holds is
//! skipped with a [`ReadDiagnostic`], as is an unknown non-critical chunk.
//!
//! Memory is bounded by budgets, not by the file: every kept record is
//! charged its decoded size against [`Limits::decoded_bytes`] before it is
//! stored, and the chunk table holds at most [`Limits::chunks`] entries.
//! Past either, the reader goes on reading, drops what does not fit, and says
//! so once with [`ReadDiagnostic::LimitReached`].

use super::coverage::{COVERAGE_RECORD_BYTES, CoverageRecord, CoverageStatement, End, Totals};
use super::event::{
    Cursor, Event, Instrumentation, Module, RecordedDiagnostic, Step, Thread, bounded_reason,
    decode_record, decode_tagged,
};
use super::format::{
    CHUNK_HEADER_BYTES, FLAG_CRITICAL, FORMAT_GENERATION, Header, HeapBytes, LimitKind, Limits,
    MAGIC, MAX_CHUNK_BYTES, MAX_END_BYTES, MAX_HEADER_BYTES, PREAMBLE_BYTES, PREFIX, SCHEMA_MAJOR,
    Sha256Digest, Tag, blob_decoded_bytes, chunk_crc, decoded_bytes,
};
use crate::cancellation::{Cancellation, Cancelled};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Reader diagnostics kept per trace; later ones are counted in `Suppressed`.
pub const MAX_READ_DIAGNOSTICS: usize = 1000;

/// Failures that leave no usable trace.
#[derive(Debug, thiserror::Error)]
pub enum TraceError {
    #[error(transparent)]
    Cancelled(#[from] Cancelled),
    #[error("not an .altrace file")]
    BadMagic,
    #[error("unsupported .altrace format generation {0}")]
    UnsupportedGeneration(u8),
    #[error("unsupported .altrace schema {major}.{minor}")]
    UnsupportedSchema { major: u16, minor: u16 },
    #[error("trace is {len} bytes, over the {limit}-byte limit")]
    FileTooLarge { len: u64, limit: u64 },
    #[error("trace header is truncated")]
    HeaderTruncated,
    #[error("trace header is {len} bytes, over the {limit}-byte limit")]
    HeaderTooLarge { len: u64, limit: u64 },
    #[error("trace header is malformed: {0}")]
    Header(String),
    #[error("trace header is invalid: {0}")]
    HeaderInvalid(super::format::FieldError),
}

/// Why reading stopped at a chunk. Every record before `index` is kept.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ChunkError {
    #[error(
        "chunk {index} ({tag}) at offset {offset}: CRC {stored:#010x} stored, {computed:#010x} computed"
    )]
    CrcMismatch {
        index: u32,
        offset: u64,
        tag: Tag,
        stored: u32,
        computed: u32,
    },
    #[error(
        "chunk {index} ({tag}) at offset {offset}: length {len} is over the {limit}-byte limit"
    )]
    OversizeLength {
        index: u32,
        offset: u64,
        tag: Tag,
        len: u32,
        limit: u32,
    },
    #[error("chunk {index} at offset {offset}: unknown critical chunk {tag}")]
    UnknownCritical { index: u32, offset: u64, tag: Tag },
    #[error("chunk {index} ({tag}) at offset {offset}: reserved flag bits {flags:#x} are set")]
    ReservedFlags {
        index: u32,
        offset: u64,
        tag: Tag,
        flags: u32,
    },
    #[error("END chunk {index} at offset {offset} is malformed: {reason}")]
    MalformedEnd {
        index: u32,
        offset: u64,
        reason: String,
    },
    #[error("END chunk {index} at offset {offset}: digest {stored} stored, {computed} computed")]
    DigestMismatch {
        index: u32,
        offset: u64,
        stored: Sha256Digest,
        computed: Sha256Digest,
    },
}

/// How much of the trace was read. `last_good_chunk` is the index of the last
/// accepted chunk, `None` when no chunk was.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Completeness {
    Complete,
    Truncated {
        last_good_chunk: Option<u32>,
    },
    Corrupt {
        last_good_chunk: Option<u32>,
        error: ChunkError,
    },
}

/// Something the reader skipped or noticed without stopping.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ReadDiagnostic {
    NewerMinorVersion {
        minor: u16,
    },
    UnknownChunkSkipped {
        index: u32,
        offset: u64,
        tag: Tag,
        len: u32,
    },
    /// `record` is the ordinal of the record inside its chunk.
    MalformedRecord {
        index: u32,
        tag: Tag,
        record: u32,
        reason: String,
    },
    /// For [`LimitKind::Chunks`], `dropped` counts chunks that were read but
    /// not listed in [`Trace::chunks`]; their records are kept.
    LimitReached {
        limit: LimitKind,
        value: u64,
        dropped: u64,
    },
    TotalsMismatch {
        what: &'static str,
        recorded: u64,
        read: u64,
    },
    TrailingBytes {
        offset: u64,
        len: u64,
    },
    Suppressed {
        count: u64,
    },
}

impl fmt::Display for ReadDiagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NewerMinorVersion { minor } => {
                write!(
                    f,
                    "schema minor version {minor} is newer; unknown fields were ignored"
                )
            }
            Self::UnknownChunkSkipped {
                index,
                offset,
                tag,
                len,
            } => write!(
                f,
                "chunk {index} at offset {offset}: skipped unknown non-critical chunk {tag} ({len} bytes)"
            ),
            Self::MalformedRecord {
                index,
                tag,
                record,
                reason,
            } => write!(
                f,
                "chunk {index} ({tag}) record {record}: skipped: {}",
                reason.escape_debug()
            ),
            Self::LimitReached {
                limit: LimitKind::Chunks,
                value,
                dropped,
            } => write!(
                f,
                "chunks limit of {value} reached; {dropped} further chunks were read but not listed"
            ),
            Self::LimitReached {
                limit,
                value,
                dropped,
            } => write!(
                f,
                "{limit} limit of {value} reached; {dropped} records dropped"
            ),
            Self::TotalsMismatch {
                what,
                recorded,
                read,
            } => write!(f, "END records {recorded} {what}, the reader kept {read}"),
            Self::TrailingBytes { offset, len } => {
                write!(f, "{len} bytes after END at offset {offset} were ignored")
            }
            Self::Suppressed { count } => write!(f, "{count} further diagnostics were suppressed"),
        }
    }
}

/// Where a chunk sits in the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ChunkInfo {
    pub index: u32,
    pub offset: u64,
    pub tag: Tag,
    pub flags: u32,
    pub len: u32,
}

impl ChunkInfo {
    pub fn is_critical(&self) -> bool {
        self.flags & FLAG_CRITICAL != 0
    }

    pub fn end_offset(&self) -> u64 {
        self.offset + CHUNK_HEADER_BYTES as u64 + u64::from(self.len)
    }
}

/// One chunk whose framing and CRC passed.
#[derive(Debug, Clone, Copy)]
pub struct Frame<'a> {
    pub info: ChunkInfo,
    pub payload: &'a [u8],
}

/// Why [`Reader::next_frame`] could not return a frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameError {
    /// The file ends inside a chunk header or payload.
    Truncated,
    Corrupt(ChunkError),
}

/// Streams chunks after validating the magic and header.
pub struct Reader<'a> {
    bytes: &'a [u8],
    limits: Limits,
    header: Header,
    pos: usize,
    next_index: u32,
}

impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8], limits: Limits) -> Result<Self, TraceError> {
        let limits = limits.clamped();
        if bytes.len() as u64 > limits.file_bytes {
            return Err(TraceError::FileTooLarge {
                len: bytes.len() as u64,
                limit: limits.file_bytes,
            });
        }
        if !bytes.starts_with(&PREFIX) {
            return Err(TraceError::BadMagic);
        }
        let magic = bytes
            .get(..MAGIC.len())
            .ok_or(TraceError::HeaderTruncated)?;
        if magic[4] != FORMAT_GENERATION {
            return Err(TraceError::UnsupportedGeneration(magic[4]));
        }
        if magic != MAGIC {
            return Err(TraceError::BadMagic);
        }
        let length = bytes
            .get(MAGIC.len()..PREAMBLE_BYTES)
            .ok_or(TraceError::HeaderTruncated)?;
        let header_len = u32::from_le_bytes([length[0], length[1], length[2], length[3]]);
        if header_len as usize > MAX_HEADER_BYTES {
            return Err(TraceError::HeaderTooLarge {
                len: u64::from(header_len),
                limit: MAX_HEADER_BYTES as u64,
            });
        }
        let header_end = PREAMBLE_BYTES + header_len as usize;
        let json = bytes
            .get(PREAMBLE_BYTES..header_end)
            .ok_or(TraceError::HeaderTruncated)?;
        let header: Header = serde_json::from_slice(json)
            .map_err(|error| TraceError::Header(bounded_reason(error)))?;
        if header.schema.major != SCHEMA_MAJOR {
            return Err(TraceError::UnsupportedSchema {
                major: header.schema.major,
                minor: header.schema.minor,
            });
        }
        header
            .validate(&limits)
            .map_err(TraceError::HeaderInvalid)?;
        Ok(Self {
            bytes,
            limits,
            header,
            pos: header_end,
            next_index: 0,
        })
    }

    pub fn header(&self) -> &Header {
        &self.header
    }

    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    /// Byte offset of the next chunk.
    pub fn position(&self) -> usize {
        self.pos
    }

    /// The next chunk, `Ok(None)` at a clean end of file. After an error the
    /// reader does not advance.
    pub fn next_frame(&mut self) -> Result<Option<Frame<'a>>, FrameError> {
        let rest = &self.bytes[self.pos..];
        if rest.is_empty() {
            return Ok(None);
        }
        let Some((head, body)) = rest.split_first_chunk::<CHUNK_HEADER_BYTES>() else {
            return Err(FrameError::Truncated);
        };
        let word =
            |at: usize| u32::from_le_bytes([head[at], head[at + 1], head[at + 2], head[at + 3]]);
        let info = ChunkInfo {
            index: self.next_index,
            offset: self.pos as u64,
            tag: Tag([head[0], head[1], head[2], head[3]]),
            flags: word(4),
            len: word(8),
        };
        let stored = word(12);
        let limit = if info.tag == Tag::END {
            MAX_END_BYTES
        } else {
            MAX_CHUNK_BYTES
        };
        if info.len > limit {
            return Err(FrameError::Corrupt(ChunkError::OversizeLength {
                index: info.index,
                offset: info.offset,
                tag: info.tag,
                len: info.len,
                limit,
            }));
        }
        let Some(payload) = body.get(..info.len as usize) else {
            return Err(FrameError::Truncated);
        };
        let computed = chunk_crc(info.tag, info.flags, payload);
        if computed != stored {
            return Err(FrameError::Corrupt(ChunkError::CrcMismatch {
                index: info.index,
                offset: info.offset,
                tag: info.tag,
                stored,
                computed,
            }));
        }
        if info.flags & !FLAG_CRITICAL != 0 {
            return Err(FrameError::Corrupt(ChunkError::ReservedFlags {
                index: info.index,
                offset: info.offset,
                tag: info.tag,
                flags: info.flags,
            }));
        }
        self.pos += CHUNK_HEADER_BYTES + payload.len();
        self.next_index += 1;
        Ok(Some(Frame { info, payload }))
    }

    /// Reads a whole trace. Limits above [`Limits::HARD`] are clamped.
    pub fn open(
        bytes: &[u8],
        limits: Limits,
        cancel: Cancellation<'_>,
    ) -> Result<Trace, TraceError> {
        cancel.check()?;
        let mut reader = Reader::new(bytes, limits)?;
        let mut builder = Builder::new(reader.header.clone(), reader.limits);
        if reader.header.schema.minor > super::format::SCHEMA_MINOR {
            builder.note(ReadDiagnostic::NewerMinorVersion {
                minor: reader.header.schema.minor,
            });
        }
        let mut last_good = None;
        let completeness = loop {
            cancel.check()?;
            let frame = match reader.next_frame() {
                Ok(Some(frame)) => frame,
                Ok(None) | Err(FrameError::Truncated) => {
                    break Completeness::Truncated {
                        last_good_chunk: last_good,
                    };
                }
                Err(FrameError::Corrupt(error)) => {
                    break Completeness::Corrupt {
                        last_good_chunk: last_good,
                        error,
                    };
                }
            };
            let info = frame.info;
            if info.tag == Tag::END {
                match builder.end(bytes, frame, cancel)? {
                    Ok(()) => {
                        builder.list_chunk(info);
                        let tail = bytes.len() - reader.position();
                        if tail > 0 {
                            builder.note(ReadDiagnostic::TrailingBytes {
                                offset: reader.position() as u64,
                                len: tail as u64,
                            });
                        }
                        break Completeness::Complete;
                    }
                    Err(error) => {
                        break Completeness::Corrupt {
                            last_good_chunk: last_good,
                            error,
                        };
                    }
                }
            }
            if !info.tag.is_known() {
                if info.is_critical() {
                    break Completeness::Corrupt {
                        last_good_chunk: last_good,
                        error: ChunkError::UnknownCritical {
                            index: info.index,
                            offset: info.offset,
                            tag: info.tag,
                        },
                    };
                }
                builder.note(ReadDiagnostic::UnknownChunkSkipped {
                    index: info.index,
                    offset: info.offset,
                    tag: info.tag,
                    len: info.len,
                });
            } else {
                builder.chunk(frame);
            }
            builder.list_chunk(info);
            last_good = Some(info.index);
        };
        Ok(builder.finish(completeness))
    }
}

/// A decoded trace, possibly partial; see [`Trace::completeness`].
#[derive(Debug, Clone)]
pub struct Trace {
    header: Header,
    modules: Vec<Module>,
    threads: Vec<Thread>,
    events: Vec<Event>,
    coverage: Vec<CoverageRecord>,
    steps: Vec<Step>,
    blobs: BTreeMap<Sha256Digest, Vec<u8>>,
    instrumentation: Vec<Instrumentation>,
    recorded_diagnostics: Vec<RecordedDiagnostic>,
    end: Option<End>,
    completeness: Completeness,
    diagnostics: Vec<ReadDiagnostic>,
    chunks: Vec<ChunkInfo>,
    decoded_bytes: u64,
}

impl Trace {
    pub fn header(&self) -> &Header {
        &self.header
    }

    pub fn modules(&self) -> &[Module] {
        &self.modules
    }

    pub fn module(&self, index: u16) -> Option<&Module> {
        self.modules.iter().find(|module| module.index == index)
    }

    pub fn threads(&self) -> &[Thread] {
        &self.threads
    }

    pub fn events(&self) -> &[Event] {
        &self.events
    }

    /// Every `COVR` record, ascending by `(module, rva)`.
    pub fn coverage_records(&self) -> &[CoverageRecord] {
        &self.coverage
    }

    /// Coverage of the modules whose file SHA-256 is `sha256`.
    pub fn coverage(&self, sha256: &Sha256Digest) -> Vec<CoverageRecord> {
        let modules: BTreeSet<u16> = self
            .modules
            .iter()
            .filter(|module| module.file_sha256.as_ref() == Some(sha256))
            .map(|module| module.index)
            .collect();
        self.coverage
            .iter()
            .filter(|record| modules.contains(&record.module))
            .copied()
            .collect()
    }

    pub fn steps(&self) -> &[Step] {
        &self.steps
    }

    pub fn blob(&self, sha256: &Sha256Digest) -> Option<&[u8]> {
        self.blobs.get(sha256).map(Vec::as_slice)
    }

    pub fn blobs(&self) -> impl Iterator<Item = (&Sha256Digest, &[u8])> {
        self.blobs
            .iter()
            .map(|(digest, bytes)| (digest, bytes.as_slice()))
    }

    pub fn instrumentation(&self) -> &[Instrumentation] {
        &self.instrumentation
    }

    /// The producer's `DIAG` records.
    pub fn recorded_diagnostics(&self) -> &[RecordedDiagnostic] {
        &self.recorded_diagnostics
    }

    pub fn end(&self) -> Option<&End> {
        self.end.as_ref()
    }

    /// The coverage statement; `None` unless the trace is complete.
    pub fn statement(&self) -> Option<&CoverageStatement> {
        self.end.as_ref().map(|end| &end.statement)
    }

    pub fn completeness(&self) -> &Completeness {
        &self.completeness
    }

    pub fn is_complete(&self) -> bool {
        self.completeness == Completeness::Complete
    }

    /// What the reader skipped or noticed.
    pub fn diagnostics(&self) -> &[ReadDiagnostic] {
        &self.diagnostics
    }

    /// Accepted chunks, in file order: the first [`Limits::chunks`] of them.
    pub fn chunks(&self) -> &[ChunkInfo] {
        &self.chunks
    }

    /// The decoded size of every record kept, as [`Limits::decoded_bytes`]
    /// measures it.
    pub fn decoded_bytes(&self) -> u64 {
        self.decoded_bytes
    }
}

struct Builder {
    trace: Trace,
    limits: Limits,
    dropped: BTreeMap<LimitKind, u64>,
    suppressed: u64,
    module_indices: BTreeSet<u16>,
    last_coverage: Option<(u16, u32)>,
    blob_total: u64,
}

impl Builder {
    fn new(header: Header, limits: Limits) -> Self {
        Self {
            trace: Trace {
                header,
                modules: Vec::new(),
                threads: Vec::new(),
                events: Vec::new(),
                coverage: Vec::new(),
                steps: Vec::new(),
                blobs: BTreeMap::new(),
                instrumentation: Vec::new(),
                recorded_diagnostics: Vec::new(),
                end: None,
                completeness: Completeness::Complete,
                diagnostics: Vec::new(),
                chunks: Vec::new(),
                decoded_bytes: 0,
            },
            limits,
            dropped: BTreeMap::new(),
            suppressed: 0,
            module_indices: BTreeSet::new(),
            last_coverage: None,
            blob_total: 0,
        }
    }

    fn note(&mut self, diagnostic: ReadDiagnostic) {
        if self.trace.diagnostics.len() < MAX_READ_DIAGNOSTICS {
            self.trace.diagnostics.push(diagnostic);
        } else {
            self.suppressed += 1;
        }
    }

    fn malformed(&mut self, info: &ChunkInfo, record: usize, reason: impl fmt::Display) {
        self.note(ReadDiagnostic::MalformedRecord {
            index: info.index,
            tag: info.tag,
            record: u32::try_from(record).unwrap_or(u32::MAX),
            reason: bounded_reason(reason),
        });
    }

    /// True when one more record of `kind` fits; counts the drop otherwise.
    fn admit(&mut self, count: usize, kind: LimitKind) -> bool {
        if count as u64 >= self.limits.value(kind) {
            *self.dropped.entry(kind).or_default() += 1;
            return false;
        }
        true
    }

    /// False, with the drop counted, once the decoded-memory budget is
    /// spent; checked before a record is decoded, so a spent budget also
    /// saves the decoding work.
    fn room(&mut self) -> bool {
        if self.trace.decoded_bytes >= self.limits.decoded_bytes {
            *self.dropped.entry(LimitKind::DecodedBytes).or_default() += 1;
            return false;
        }
        true
    }

    /// Charges `cost` decoded bytes before a record is stored; false, with
    /// the drop counted, when it does not fit.
    fn charge(&mut self, cost: u64) -> bool {
        let total = self.trace.decoded_bytes.saturating_add(cost);
        if total > self.limits.decoded_bytes {
            *self.dropped.entry(LimitKind::DecodedBytes).or_default() += 1;
            return false;
        }
        self.trace.decoded_bytes = total;
        true
    }

    fn keep<T: HeapBytes>(&mut self, record: &T) -> bool {
        self.charge(decoded_bytes(record))
    }

    /// Lists a chunk while the table has room; later chunks are still read,
    /// and counted.
    fn list_chunk(&mut self, info: ChunkInfo) {
        if self.trace.chunks.len() < self.limits.chunks {
            self.trace.chunks.push(info);
        } else {
            *self.dropped.entry(LimitKind::Chunks).or_default() += 1;
        }
    }

    fn chunk(&mut self, frame: Frame<'_>) {
        let info = frame.info;
        match info.tag {
            Tag::MODS => self.json_lines(&info, frame.payload, Self::module),
            Tag::THRD => self.json_lines(&info, frame.payload, Self::thread),
            Tag::EVNT => self.json_lines(&info, frame.payload, Self::event),
            Tag::INST => self.json_lines(&info, frame.payload, Self::instrumentation),
            Tag::DIAG => self.json_lines(&info, frame.payload, Self::diagnostic),
            Tag::COVR => self.coverage(&info, frame.payload),
            Tag::STEP => self.steps(&info, frame.payload),
            Tag::BLOB => self.blobs(&info, frame.payload),
            _ => {}
        }
    }

    fn json_lines(
        &mut self,
        info: &ChunkInfo,
        payload: &[u8],
        mut accept: impl FnMut(&mut Self, &[u8]) -> Result<(), String>,
    ) {
        let mut lines = payload.split(|&byte| byte == b'\n').enumerate().peekable();
        while let Some((record, line)) = lines.next() {
            let last = lines.peek().is_none();
            if last && line.is_empty() {
                break;
            }
            let result = if last {
                Err("record is not terminated by a newline".to_owned())
            } else if line.is_empty() {
                Err("empty record".to_owned())
            } else if line.len() > self.limits.record_bytes {
                Err(format!(
                    "record is {} bytes, over the {}-byte limit",
                    line.len(),
                    self.limits.record_bytes
                ))
            } else {
                accept(self, line)
            };
            if let Err(reason) = result {
                self.malformed(info, record, reason);
            }
        }
    }

    fn module(&mut self, line: &[u8]) -> Result<(), String> {
        if !self.admit(self.trace.modules.len(), LimitKind::Modules) || !self.room() {
            return Ok(());
        }
        let module: Module = decode_record(line, &self.limits)?;
        if self.module_indices.contains(&module.index) {
            return Err(format!("duplicate module index {}", module.index));
        }
        if self.keep(&module) {
            self.module_indices.insert(module.index);
            self.trace.modules.push(module);
        }
        Ok(())
    }

    fn thread(&mut self, line: &[u8]) -> Result<(), String> {
        if !self.admit(self.trace.threads.len(), LimitKind::Threads) || !self.room() {
            return Ok(());
        }
        let thread: Thread = decode_record(line, &self.limits)?;
        if self.keep(&thread) {
            self.trace.threads.push(thread);
        }
        Ok(())
    }

    fn event(&mut self, line: &[u8]) -> Result<(), String> {
        if !self.admit(self.trace.events.len(), LimitKind::Events) || !self.room() {
            return Ok(());
        }
        let event: Event = decode_tagged(line, &self.limits)?;
        if self.keep(&event) {
            self.trace.events.push(event);
        }
        Ok(())
    }

    fn instrumentation(&mut self, line: &[u8]) -> Result<(), String> {
        let count = self.trace.instrumentation.len();
        if !self.admit(count, LimitKind::InstrumentationRecords) || !self.room() {
            return Ok(());
        }
        let record: Instrumentation = decode_tagged(line, &self.limits)?;
        if self.keep(&record) {
            self.trace.instrumentation.push(record);
        }
        Ok(())
    }

    fn diagnostic(&mut self, line: &[u8]) -> Result<(), String> {
        let count = self.trace.recorded_diagnostics.len();
        if !self.admit(count, LimitKind::DiagnosticRecords) || !self.room() {
            return Ok(());
        }
        let record: RecordedDiagnostic = decode_tagged(line, &self.limits)?;
        if self.keep(&record) {
            self.trace.recorded_diagnostics.push(record);
        }
        Ok(())
    }

    fn coverage(&mut self, info: &ChunkInfo, payload: &[u8]) {
        let (records, rest) = payload.as_chunks::<COVERAGE_RECORD_BYTES>();
        for (ordinal, bytes) in records.iter().enumerate() {
            let record = CoverageRecord::decode(bytes);
            if let Err(error) = record.validate() {
                self.malformed(info, ordinal, error);
                continue;
            }
            if self.last_coverage.is_some_and(|last| last >= record.key()) {
                self.malformed(
                    info,
                    ordinal,
                    "coverage record is not above the previous (module, rva)",
                );
                continue;
            }
            if !self.admit(self.trace.coverage.len(), LimitKind::CoverageRecords)
                || !self.keep(&record)
            {
                continue;
            }
            self.last_coverage = Some(record.key());
            self.trace.coverage.push(record);
        }
        if !rest.is_empty() {
            self.malformed(
                info,
                records.len(),
                "partial coverage record at the chunk end",
            );
        }
    }

    fn steps(&mut self, info: &ChunkInfo, payload: &[u8]) {
        let mut cursor = Cursor { bytes: payload };
        let mut ordinal = 0usize;
        while !cursor.bytes.is_empty() {
            let body = match cursor.u16().and_then(|len| cursor.take(usize::from(len))) {
                Ok(body) => body,
                Err(_) => {
                    self.malformed(info, ordinal, "step record runs past the chunk end");
                    return;
                }
            };
            if self.admit(self.trace.steps.len(), LimitKind::StepRecords) && self.room() {
                match Step::decode_body(body) {
                    Ok(step) => {
                        if self.keep(&step) {
                            self.trace.steps.push(step);
                        }
                    }
                    Err(reason) => self.malformed(info, ordinal, reason),
                }
            }
            ordinal += 1;
        }
    }

    fn blobs(&mut self, info: &ChunkInfo, payload: &[u8]) {
        let mut cursor = Cursor { bytes: payload };
        let mut ordinal = 0usize;
        while !cursor.bytes.is_empty() {
            let parsed = cursor.take(32).and_then(|digest| {
                let len = cursor.u32()? as usize;
                Ok((digest, cursor.take(len)?))
            });
            let Ok((stored, bytes)) = parsed else {
                self.malformed(info, ordinal, "blob record runs past the chunk end");
                return;
            };
            let mut digest = [0u8; 32];
            digest.copy_from_slice(stored);
            let digest = Sha256Digest(digest);
            let reason = if bytes.len() > self.limits.blob_bytes {
                Some(format!(
                    "blob is {} bytes, over the {}-byte limit",
                    bytes.len(),
                    self.limits.blob_bytes
                ))
            } else if Sha256Digest::of(bytes) != digest {
                Some("blob bytes do not match their SHA-256".to_owned())
            } else if self.trace.blobs.contains_key(&digest) {
                Some("duplicate blob".to_owned())
            } else {
                None
            };
            if let Some(reason) = reason {
                self.malformed(info, ordinal, reason);
            } else if self.admit(self.trace.blobs.len(), LimitKind::Blobs) {
                if self.blob_total + bytes.len() as u64 > self.limits.blob_total_bytes {
                    *self.dropped.entry(LimitKind::BlobTotalBytes).or_default() += 1;
                } else if self.charge(blob_decoded_bytes(bytes.len())) {
                    self.blob_total += bytes.len() as u64;
                    self.trace.blobs.insert(digest, bytes.to_vec());
                }
            }
            ordinal += 1;
        }
    }

    /// Validates `END `. The outer error is cancellation during hashing.
    fn end(
        &mut self,
        bytes: &[u8],
        frame: Frame<'_>,
        cancel: Cancellation<'_>,
    ) -> Result<Result<(), ChunkError>, Cancelled> {
        let info = frame.info;
        let malformed = |reason: String| ChunkError::MalformedEnd {
            index: info.index,
            offset: info.offset,
            reason,
        };
        let end: End = match serde_json::from_slice(frame.payload) {
            Ok(end) => end,
            Err(error) => return Ok(Err(malformed(bounded_reason(error)))),
        };
        if let Err(error) = end.statement.validate(&self.limits) {
            return Ok(Err(malformed(bounded_reason(error))));
        }
        let mut digest = Sha256::new();
        for part in bytes[..info.offset as usize].chunks(1 << 20) {
            cancel.check()?;
            digest.update(part);
        }
        let computed = Sha256Digest(digest.finalize().into());
        if computed != end.sha256 {
            return Ok(Err(ChunkError::DigestMismatch {
                index: info.index,
                offset: info.offset,
                stored: end.sha256,
                computed,
            }));
        }
        self.check_totals(&end.totals);
        self.trace.end = Some(end);
        Ok(Ok(()))
    }

    fn check_totals(&mut self, recorded: &Totals) {
        let trace = &self.trace;
        let read = [
            ("modules", recorded.modules, trace.modules.len()),
            ("threads", recorded.threads, trace.threads.len()),
            ("events", recorded.events, trace.events.len()),
            ("coverage records", recorded.coverage, trace.coverage.len()),
            ("steps", recorded.steps, trace.steps.len()),
            ("blobs", recorded.blobs, trace.blobs.len()),
            (
                "instrumentation records",
                recorded.instrumentation,
                trace.instrumentation.len(),
            ),
            (
                "diagnostic records",
                recorded.diagnostics,
                trace.recorded_diagnostics.len(),
            ),
        ];
        for (what, recorded, read) in read {
            if recorded != read as u64 {
                self.note(ReadDiagnostic::TotalsMismatch {
                    what,
                    recorded,
                    read: read as u64,
                });
            }
        }
    }

    fn finish(mut self, completeness: Completeness) -> Trace {
        for (limit, dropped) in std::mem::take(&mut self.dropped) {
            self.trace.diagnostics.push(ReadDiagnostic::LimitReached {
                limit,
                value: self.limits.value(limit),
                dropped,
            });
        }
        if self.suppressed > 0 {
            self.trace.diagnostics.push(ReadDiagnostic::Suppressed {
                count: self.suppressed,
            });
        }
        self.trace.completeness = completeness;
        self.trace
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_mutations as mutations;
    use crate::trace::event::{EventKind, InstrumentationKind};
    use crate::trace::format::FLAG_CRITICAL;
    use crate::trace::golden::{self, FIXTURE};

    fn open(bytes: &[u8]) -> Trace {
        Reader::open(bytes, Limits::default(), Cancellation::NEVER).unwrap()
    }

    fn open_with(bytes: &[u8], limits: Limits) -> Trace {
        Reader::open(bytes, limits, Cancellation::NEVER).unwrap()
    }

    /// The golden's chunks as (offset, end offset), END last.
    fn golden_layout() -> Vec<(u64, u64)> {
        let mut reader = Reader::new(FIXTURE, Limits::default()).unwrap();
        let mut layout = Vec::new();
        while let Some(frame) = reader.next_frame().unwrap() {
            layout.push((frame.info.offset, frame.info.end_offset()));
        }
        layout
    }

    fn malformed_count(trace: &Trace) -> usize {
        trace
            .diagnostics()
            .iter()
            .filter(|d| matches!(d, ReadDiagnostic::MalformedRecord { .. }))
            .count()
    }

    #[test]
    fn truncation_at_every_offset_keeps_the_good_prefix() {
        let layout = golden_layout();
        assert_eq!(layout.len(), 9);
        let first_chunk = layout[0].0 as usize;
        for len in 0..FIXTURE.len() {
            let cut = &FIXTURE[..len];
            if len < first_chunk {
                assert!(
                    Reader::open(cut, Limits::default(), Cancellation::NEVER).is_err(),
                    "{len}"
                );
                continue;
            }
            let trace = open(cut);
            let good = layout
                .iter()
                .take_while(|(_, end)| *end <= len as u64)
                .count();
            assert_eq!(
                trace.completeness(),
                &Completeness::Truncated {
                    last_good_chunk: good.checked_sub(1).map(|n| n as u32)
                },
                "cut at {len}"
            );
            assert_eq!(trace.chunks().len(), good, "cut at {len}");
            assert!(trace.statement().is_none());
            assert_eq!(malformed_count(&trace), 0, "cut at {len}");
            let expected_events = if good >= 3 { 6 } else { 0 };
            assert_eq!(trace.events().len(), expected_events, "cut at {len}");
        }
        assert!(open(FIXTURE).is_complete());
    }

    #[test]
    fn truncation_at_each_chunk_boundary_names_the_last_good_chunk() {
        for (index, (_, end)) in golden_layout().into_iter().enumerate().take(8) {
            let trace = open(&FIXTURE[..end as usize]);
            assert_eq!(
                trace.completeness(),
                &Completeness::Truncated {
                    last_good_chunk: Some(index as u32)
                }
            );
            assert_eq!(trace.modules().len(), 1);
            assert_eq!(trace.threads().len(), usize::from(index >= 1));
            assert_eq!(
                trace.coverage_records().len(),
                if index >= 3 { 2 } else { 0 }
            );
            assert_eq!(trace.steps().len(), usize::from(index >= 4));
            assert_eq!(trace.blobs().count(), usize::from(index >= 5));
            assert_eq!(
                trace.instrumentation().len(),
                if index >= 6 { 2 } else { 0 }
            );
            assert_eq!(trace.recorded_diagnostics().len(), usize::from(index >= 7));
        }
    }

    #[test]
    fn a_flipped_crc_byte_stops_at_the_last_good_chunk() {
        for (index, (offset, _)) in golden_layout().into_iter().enumerate() {
            for byte in 12..16 {
                let mut bytes = FIXTURE.to_vec();
                bytes[offset as usize + byte] ^= 0x40;
                let trace = open(&bytes);
                let Completeness::Corrupt {
                    last_good_chunk,
                    error: ChunkError::CrcMismatch { index: bad, .. },
                } = trace.completeness()
                else {
                    panic!("chunk {index} byte {byte}: {:?}", trace.completeness());
                };
                assert_eq!(*bad, index as u32);
                assert_eq!(*last_good_chunk, index.checked_sub(1).map(|n| n as u32));
                assert_eq!(trace.chunks().len(), index);
                assert_eq!(trace.modules().len(), usize::from(index >= 1));
            }
        }
        // A flipped payload byte is caught the same way.
        let (offset, _) = golden_layout()[2];
        let mut bytes = FIXTURE.to_vec();
        bytes[offset as usize + 20] ^= 1;
        assert!(matches!(
            open(&bytes).completeness(),
            Completeness::Corrupt {
                last_good_chunk: Some(1),
                error: ChunkError::CrcMismatch { index: 2, .. }
            }
        ));
    }

    #[test]
    fn an_oversize_length_is_a_typed_error() {
        let layout = golden_layout();
        for (index, len) in [
            (2usize, MAX_CHUNK_BYTES + 1),
            (4, u32::MAX),
            (8, MAX_END_BYTES + 1),
        ] {
            let mut bytes = FIXTURE.to_vec();
            let at = layout[index].0 as usize + 8;
            bytes[at..at + 4].copy_from_slice(&len.to_le_bytes());
            let trace = open(&bytes);
            let Completeness::Corrupt {
                last_good_chunk,
                error:
                    ChunkError::OversizeLength {
                        index: bad,
                        len: seen,
                        ..
                    },
            } = trace.completeness()
            else {
                panic!("chunk {index}: {:?}", trace.completeness());
            };
            assert_eq!((*bad, *seen), (index as u32, len));
            assert_eq!(*last_good_chunk, Some(index as u32 - 1));
            assert_eq!(trace.modules().len(), 1);
        }
    }

    #[test]
    fn unknown_chunks_are_skipped_or_rejected_by_criticality() {
        let mut chunks = golden::data_chunks();
        chunks.insert(3, (Tag(*b"XTRA"), 0, b"future data".to_vec()));
        let skipped = open(&golden::assemble(
            golden::HEADER,
            &chunks,
            golden::TOTALS,
            golden::STATEMENT,
        ));
        assert!(skipped.is_complete());
        assert_eq!(
            skipped.diagnostics(),
            [ReadDiagnostic::UnknownChunkSkipped {
                index: 3,
                offset: skipped.chunks()[3].offset,
                tag: Tag(*b"XTRA"),
                len: 11,
            }]
        );
        assert_eq!(skipped.coverage_records().len(), 2);

        chunks[3].1 = FLAG_CRITICAL;
        let rejected = open(&golden::assemble(
            golden::HEADER,
            &chunks,
            golden::TOTALS,
            golden::STATEMENT,
        ));
        assert!(matches!(
            rejected.completeness(),
            Completeness::Corrupt {
                last_good_chunk: Some(2),
                error: ChunkError::UnknownCritical { index: 3, .. }
            }
        ));
        assert_eq!(rejected.events().len(), 6);
        assert!(rejected.coverage_records().is_empty());

        chunks[3].1 = 2;
        let reserved = open(&golden::assemble(
            golden::HEADER,
            &chunks,
            golden::TOTALS,
            golden::STATEMENT,
        ));
        assert!(matches!(
            reserved.completeness(),
            Completeness::Corrupt {
                error: ChunkError::ReservedFlags {
                    index: 3,
                    flags: 2,
                    ..
                },
                ..
            }
        ));
    }

    #[test]
    fn end_is_checked() {
        let chunks = golden::data_chunks();
        let mut bytes =
            golden::assemble(golden::HEADER, &chunks, golden::TOTALS, golden::STATEMENT);
        // Rewrite END with a wrong digest but a valid CRC.
        let end_at = golden_layout()[8].0 as usize;
        let wrong = format!(
            r#"{{"totals":{},"statement":{},"sha256":"{}"}}"#,
            golden::TOTALS,
            golden::STATEMENT,
            "00".repeat(32)
        );
        bytes.truncate(end_at);
        bytes.extend_from_slice(&golden::chunk(Tag::END, FLAG_CRITICAL, wrong.as_bytes()));
        let trace = open(&bytes);
        assert!(matches!(
            trace.completeness(),
            Completeness::Corrupt {
                last_good_chunk: Some(7),
                error: ChunkError::DigestMismatch { index: 8, .. }
            }
        ));
        assert!(trace.statement().is_none());
        assert_eq!(trace.events().len(), 6);

        bytes.truncate(end_at);
        bytes.extend_from_slice(&golden::chunk(Tag::END, FLAG_CRITICAL, b"{}"));
        assert!(matches!(
            open(&bytes).completeness(),
            Completeness::Corrupt {
                error: ChunkError::MalformedEnd { index: 8, .. },
                ..
            }
        ));

        let wrong_totals = golden::TOTALS.replace("\"events\":6", "\"events\":7");
        let trace = open(&golden::assemble(
            golden::HEADER,
            &chunks,
            &wrong_totals,
            golden::STATEMENT,
        ));
        assert!(trace.is_complete());
        assert_eq!(
            trace.diagnostics(),
            [ReadDiagnostic::TotalsMismatch {
                what: "events",
                recorded: 7,
                read: 6
            }]
        );

        let mut trailing = FIXTURE.to_vec();
        trailing.extend_from_slice(b"junk");
        let trace = open(&trailing);
        assert!(trace.is_complete());
        assert_eq!(
            trace.diagnostics(),
            [ReadDiagnostic::TrailingBytes {
                offset: FIXTURE.len() as u64,
                len: 4
            }]
        );
    }

    #[test]
    fn header_failures_are_typed() {
        assert!(matches!(open_err(b""), TraceError::BadMagic));
        assert!(matches!(open_err(b"ALTR\x01\r\n\0"), TraceError::BadMagic));
        assert!(matches!(
            open_err(b"ALTT\x02\r\n\0\0\0\0\0"),
            TraceError::UnsupportedGeneration(2)
        ));
        assert!(matches!(
            open_err(b"ALTT\x01\n\0\0\0\0\0\0"),
            TraceError::BadMagic
        ));
        assert!(matches!(
            open_err(b"ALTT\x01\r\n\0\x02"),
            TraceError::HeaderTruncated
        ));
        assert!(matches!(
            open_err(&FIXTURE[..40]),
            TraceError::HeaderTruncated
        ));

        let mut large = MAGIC.to_vec();
        large.extend_from_slice(&(MAX_HEADER_BYTES as u32 + 1).to_le_bytes());
        large.resize(large.len() + MAX_HEADER_BYTES + 1, b' ');
        assert!(matches!(
            open_err(&large),
            TraceError::HeaderTooLarge { .. }
        ));

        let v2 = golden::HEADER.replace("\"major\":1", "\"major\":2");
        let bytes = golden::assemble(&v2, &[], golden::EMPTY_TOTALS, golden::STATEMENT);
        assert!(matches!(
            open_err(&bytes),
            TraceError::UnsupportedSchema { major: 2, .. }
        ));

        let bytes = golden::assemble(
            "{\"schema\":1}",
            &[],
            golden::EMPTY_TOTALS,
            golden::STATEMENT,
        );
        assert!(matches!(open_err(&bytes), TraceError::Header(_)));

        let long_name = golden::HEADER.replace("golden.exe", &"n".repeat(521));
        let bytes = golden::assemble(&long_name, &[], golden::EMPTY_TOTALS, golden::STATEMENT);
        assert!(matches!(open_err(&bytes), TraceError::HeaderInvalid(_)));

        let limits = Limits {
            file_bytes: FIXTURE.len() as u64 - 1,
            ..Limits::default()
        };
        assert!(matches!(
            Reader::open(FIXTURE, limits, Cancellation::NEVER),
            Err(TraceError::FileTooLarge { .. })
        ));
        let cancelled = || true;
        assert!(matches!(
            Reader::open(FIXTURE, Limits::default(), Cancellation::new(&cancelled)),
            Err(TraceError::Cancelled(_))
        ));
    }

    fn open_err(bytes: &[u8]) -> TraceError {
        Reader::open(bytes, Limits::default(), Cancellation::NEVER).unwrap_err()
    }

    #[test]
    fn a_newer_minor_version_loads_with_unknown_fields_and_kinds() {
        let header = golden::HEADER
            .replace("\"minor\":0", "\"minor\":3")
            .replace(
                "\"cloak\":\"basic\"",
                "\"cloak\":\"paranoid\",\"added\":{\"x\":1}",
            );
        let events = "{\"seq\":1,\"kind\":\"KernelIoctl\",\"code\":5}\n{\"seq\":2,\"kind\":\"ModuleLoad\",\"module\":0,\"new_field\":[1]}\n";
        let inst = "{\"seq\":3,\"kind\":\"Hypercall\"}\n";
        let chunks = vec![
            (Tag::EVNT, FLAG_CRITICAL, events.as_bytes().to_vec()),
            (Tag::INST, 0, inst.as_bytes().to_vec()),
        ];
        let totals = golden::EMPTY_TOTALS
            .replace("\"events\":0", "\"events\":2")
            .replace("\"instrumentation\":0", "\"instrumentation\":1");
        let trace = open(&golden::assemble(
            &header,
            &chunks,
            &totals,
            golden::STATEMENT,
        ));
        assert!(trace.is_complete());
        assert_eq!(
            trace.diagnostics(),
            [ReadDiagnostic::NewerMinorVersion { minor: 3 }]
        );
        assert_eq!(
            trace.header().cloak,
            Some(crate::trace::format::CloakProfile::Other(
                "paranoid".to_owned()
            ))
        );
        assert_eq!(
            trace.events()[0].kind,
            EventKind::Unknown {
                kind: "KernelIoctl".to_owned()
            }
        );
        assert_eq!(trace.events()[1].kind, EventKind::ModuleLoad { module: 0 });
        assert_eq!(
            trace.instrumentation()[0].kind,
            InstrumentationKind::Unknown {
                kind: "Hypercall".to_owned()
            }
        );
    }

    #[test]
    fn malformed_records_are_skipped_inside_a_good_chunk() {
        let events = concat!(
            "{\"seq\":1,\"kind\":\"ModuleLoad\",\"module\":0}\n",
            "not json\n",
            "\n",
            "{\"seq\":2,\"kind\":\"ModuleLoad\"}\n",
            "{\"seq\":3,\"kind\":\"ModuleUnload\",\"module\":0}\n",
            "{\"seq\":4,\"kind\":\"ModuleLoad\",\"module\":1}",
        );
        let modules = concat!(
            "{\"index\":0,\"base\":\"0x1000\",\"size\":16}\n",
            "{\"index\":0,\"base\":\"0x2000\",\"size\":16}\n",
        );
        let chunks = vec![
            (Tag::MODS, FLAG_CRITICAL, modules.as_bytes().to_vec()),
            (Tag::EVNT, FLAG_CRITICAL, events.as_bytes().to_vec()),
        ];
        let trace = open(&golden::assemble(
            golden::HEADER,
            &chunks,
            golden::EMPTY_TOTALS,
            golden::STATEMENT,
        ));
        assert!(trace.is_complete());
        assert_eq!(trace.modules().len(), 1);
        let seqs: Vec<u64> = trace.events().iter().map(|e| e.seq).collect();
        assert_eq!(seqs, [1, 3]);
        let records: Vec<(Tag, u32)> = trace
            .diagnostics()
            .iter()
            .filter_map(|d| match d {
                ReadDiagnostic::MalformedRecord { tag, record, .. } => Some((*tag, *record)),
                _ => None,
            })
            .collect();
        assert_eq!(
            records,
            [
                (Tag::MODS, 1),
                (Tag::EVNT, 1),
                (Tag::EVNT, 2),
                (Tag::EVNT, 3),
                (Tag::EVNT, 5)
            ]
        );
    }

    #[test]
    fn binary_records_are_checked_one_by_one() {
        let mut coverage = Vec::new();
        for (module, rva, size, hits) in [
            (0u16, 0x20u32, 4u16, 1u32),
            (0, 0x10, 4, 1),
            (0, 0x30, 0, 1),
            (1, 0, 4, 2),
        ] {
            CoverageRecord {
                module,
                rva,
                size,
                hits,
            }
            .encode(&mut coverage);
        }
        coverage.extend_from_slice(&[1, 2, 3]);

        let good = golden::step_payload();
        let mut steps = good.clone();
        let mut bad = good.clone();
        bad[2 + 20] = 0; // insn_len 0
        steps.extend_from_slice(&bad);
        steps.extend_from_slice(&good);
        steps.extend_from_slice(&[0xFF, 0x00, 1, 2]); // body runs past the end

        let mut blobs = golden::blob_payload();
        let mut tampered = golden::blob_payload();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        blobs.extend_from_slice(&tampered);
        blobs.extend_from_slice(&golden::blob_payload());
        let mut oversize = Sha256Digest::of(&[0; 4097]).0.to_vec();
        oversize.extend_from_slice(&4097u32.to_le_bytes());
        oversize.extend_from_slice(&[0; 4097]);
        blobs.extend_from_slice(&oversize);

        let chunks = vec![
            (Tag::COVR, FLAG_CRITICAL, coverage),
            (Tag::STEP, 0, steps),
            (Tag::BLOB, 0, blobs),
        ];
        let trace = open(&golden::assemble(
            golden::HEADER,
            &chunks,
            golden::EMPTY_TOTALS,
            golden::STATEMENT,
        ));
        let keys: Vec<(u16, u32)> = trace
            .coverage_records()
            .iter()
            .map(CoverageRecord::key)
            .collect();
        assert_eq!(keys, [(0, 0x20), (1, 0)]);
        assert_eq!(trace.steps().len(), 2);
        assert_eq!(trace.blobs().count(), 1);
        let records: Vec<(Tag, u32)> = trace
            .diagnostics()
            .iter()
            .filter_map(|d| match d {
                ReadDiagnostic::MalformedRecord { tag, record, .. } => Some((*tag, *record)),
                _ => None,
            })
            .collect();
        assert_eq!(
            records,
            [
                (Tag::COVR, 1),
                (Tag::COVR, 2),
                (Tag::COVR, 4),
                (Tag::STEP, 1),
                (Tag::STEP, 3),
                (Tag::BLOB, 1),
                (Tag::BLOB, 2),
                (Tag::BLOB, 3),
            ]
        );
    }

    #[test]
    fn reader_budgets_drop_records_and_say_so() {
        let mut modules = String::new();
        let mut threads = String::new();
        let mut events = String::new();
        let mut inst = String::new();
        let mut diag = String::new();
        let mut coverage = Vec::new();
        let mut steps = Vec::new();
        let mut blobs = Vec::new();
        for n in 0..3u32 {
            modules.push_str(&format!(
                "{{\"index\":{n},\"base\":\"0x{n}000\",\"size\":16}}\n"
            ));
            threads.push_str(&format!("{{\"tid\":{n}}}\n"));
            events.push_str(&format!(
                "{{\"seq\":{n},\"kind\":\"ModuleLoad\",\"module\":0}}\n"
            ));
            inst.push_str(&format!("{{\"seq\":{n},\"kind\":\"PebField\",\"field\":\"f\",\"offset\":2,\"old\":\"0x1\",\"new\":\"0x0\"}}\n"));
            diag.push_str("{\"kind\":\"Note\",\"code\":\"c\",\"message\":\"m\"}\n");
            CoverageRecord {
                module: 0,
                rva: n,
                size: 1,
                hits: 1,
            }
            .encode(&mut coverage);
            steps.extend_from_slice(&golden::step_payload());
            let bytes = vec![n as u8; 8];
            blobs.extend_from_slice(&Sha256Digest::of(&bytes).0);
            blobs.extend_from_slice(&8u32.to_le_bytes());
            blobs.extend_from_slice(&bytes);
        }
        let chunks = vec![
            (Tag::MODS, FLAG_CRITICAL, modules.into_bytes()),
            (Tag::THRD, FLAG_CRITICAL, threads.into_bytes()),
            (Tag::EVNT, FLAG_CRITICAL, events.into_bytes()),
            (Tag::COVR, FLAG_CRITICAL, coverage),
            (Tag::STEP, 0, steps),
            (Tag::BLOB, 0, blobs),
            (Tag::INST, 0, inst.into_bytes()),
            (Tag::DIAG, 0, diag.into_bytes()),
        ];
        let totals = r#"{"modules":3,"threads":3,"events":3,"coverage":3,"steps":3,"blobs":3,"instrumentation":3,"diagnostics":3}"#;
        let bytes = golden::assemble(golden::HEADER, &chunks, totals, golden::STATEMENT);
        let all = open(&bytes);
        assert!(all.is_complete());
        assert!(all.diagnostics().is_empty(), "{:?}", all.diagnostics());

        let limits = Limits {
            modules: 1,
            threads: 2,
            events: 1,
            coverage_records: 2,
            step_records: 1,
            blobs: 2,
            instrumentation_records: 1,
            diagnostic_records: 2,
            ..Limits::default()
        };
        let trace = open_with(&bytes, limits);
        assert!(trace.is_complete());
        assert_eq!(trace.modules().len(), 1);
        assert_eq!(trace.threads().len(), 2);
        assert_eq!(trace.events().len(), 1);
        assert_eq!(trace.coverage_records().len(), 2);
        assert_eq!(trace.steps().len(), 1);
        assert_eq!(trace.blobs().count(), 2);
        assert_eq!(trace.instrumentation().len(), 1);
        assert_eq!(trace.recorded_diagnostics().len(), 2);
        let reached: Vec<(LimitKind, u64, u64)> = trace
            .diagnostics()
            .iter()
            .filter_map(|d| match d {
                ReadDiagnostic::LimitReached {
                    limit,
                    value,
                    dropped,
                } => Some((*limit, *value, *dropped)),
                _ => None,
            })
            .collect();
        assert_eq!(
            reached,
            [
                (LimitKind::Modules, 1, 2),
                (LimitKind::Threads, 2, 1),
                (LimitKind::Events, 1, 2),
                (LimitKind::Blobs, 2, 1),
                (LimitKind::CoverageRecords, 2, 1),
                (LimitKind::StepRecords, 1, 2),
                (LimitKind::InstrumentationRecords, 1, 2),
                (LimitKind::DiagnosticRecords, 2, 1),
            ]
        );
        let mismatches = trace
            .diagnostics()
            .iter()
            .filter(|d| matches!(d, ReadDiagnostic::TotalsMismatch { .. }))
            .count();
        assert_eq!(mismatches, 8);

        let total = Limits {
            blob_total_bytes: 20,
            ..Limits::default()
        };
        let trace = open_with(&bytes, total);
        assert_eq!(trace.blobs().count(), 2);
        assert!(trace.diagnostics().contains(&ReadDiagnostic::LimitReached {
            limit: LimitKind::BlobTotalBytes,
            value: 20,
            dropped: 1
        }));
    }

    #[test]
    fn byte_budgets_reject_oversize_records() {
        let limits = Limits::default();
        let ok_name = "n".repeat(limits.string_bytes);
        let long_name = "n".repeat(limits.string_bytes + 1);
        let long_decoded = "d".repeat(limits.unicode_string_bytes + 1);
        let ok_decoded = "d".repeat(limits.unicode_string_bytes);
        let call = |name: &str, decoded: &str| {
            format!(
                "{{\"seq\":1,\"kind\":\"ApiCall\",\"call_id\":1,\"api\":{{\"library\":\"k\",\"symbol\":\"{name}\"}},\"args\":[{{\"name\":\"a\",\"ty\":\"t\",\"raw\":\"0x0\",\"decoded\":\"{decoded}\"}}],\"caller\":{{\"va\":\"0x0\"}}}}\n"
            )
        };
        let pad = format!(
            "{{\"seq\":9,\"kind\":\"Note\",\"pad\":\"{}\"}}\n",
            "p".repeat(limits.record_bytes)
        );
        let events = [
            call(&ok_name, &ok_decoded),
            call(&long_name, "x"),
            call("CreateFileW", &long_decoded),
        ]
        .concat();
        let chunks = vec![
            (Tag::EVNT, FLAG_CRITICAL, events.into_bytes()),
            (Tag::DIAG, 0, pad.into_bytes()),
        ];
        let trace = open(&golden::assemble(
            golden::HEADER,
            &chunks,
            golden::EMPTY_TOTALS,
            golden::STATEMENT,
        ));
        assert_eq!(trace.events().len(), 1);
        assert!(trace.recorded_diagnostics().is_empty());
        let reasons: Vec<&str> = trace
            .diagnostics()
            .iter()
            .filter_map(|d| match d {
                ReadDiagnostic::MalformedRecord { reason, .. } => Some(reason.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(reasons.len(), 3, "{reasons:?}");
        assert!(
            reasons[0].starts_with("api.symbol is 521 bytes"),
            "{}",
            reasons[0]
        );
        assert!(
            reasons[1].starts_with("arg.decoded is 2049 bytes"),
            "{}",
            reasons[1]
        );
        assert!(
            reasons[2].contains("over the 65536-byte limit"),
            "{}",
            reasons[2]
        );
    }

    #[test]
    fn diagnostics_are_capped() {
        let lines = "x\n".repeat(MAX_READ_DIAGNOSTICS + 5);
        let chunks = vec![(Tag::EVNT, FLAG_CRITICAL, lines.into_bytes())];
        let trace = open(&golden::assemble(
            golden::HEADER,
            &chunks,
            golden::EMPTY_TOTALS,
            golden::STATEMENT,
        ));
        assert_eq!(trace.diagnostics().len(), MAX_READ_DIAGNOSTICS + 1);
        assert_eq!(
            trace.diagnostics().last(),
            Some(&ReadDiagnostic::Suppressed { count: 5 })
        );
    }

    #[test]
    fn byte_mutations_never_panic_and_never_read_clean() {
        let mut opened = 0;
        for (case, bytes) in mutations::byte_mutations(FIXTURE, 5000, 0x7A11_7ACE).enumerate() {
            let Ok(trace) = Reader::open(&bytes, Limits::default(), Cancellation::NEVER) else {
                continue;
            };
            opened += 1;
            if bytes != FIXTURE {
                assert!(
                    !(trace.is_complete() && trace.diagnostics().is_empty()),
                    "case {case} read clean after a mutation"
                );
            }
        }
        // Most mutations land after the header and must yield a partial trace.
        assert!(opened > 2500, "{opened}");
    }

    fn limit_reached(trace: &Trace) -> Vec<(LimitKind, u64, u64)> {
        trace
            .diagnostics()
            .iter()
            .filter_map(|d| match d {
                ReadDiagnostic::LimitReached {
                    limit,
                    value,
                    dropped,
                } => Some((*limit, *value, *dropped)),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn decoded_memory_is_charged_before_records_are_kept() {
        use crate::trace::event::ApiArg;
        use std::mem::size_of;
        // The review's amplification: ApiCall lines of 64 minimal arguments,
        // about 32 bytes of JSON each and several times that once decoded.
        let arg = r#"{"name":"","ty":"","raw":"0x0"}"#;
        let line = format!(
            r#"{{"seq":1,"kind":"ApiCall","call_id":1,"api":{{"library":"k","symbol":"s"}},"args":[{}],"caller":{{"va":"0x0"}}}}"#,
            [arg; 64].join(",")
        );
        let lines = 100;
        let events = format!("{line}\n").repeat(lines);
        // Measured here by hand: the inline event, 64 inline arguments and the
        // two one-byte names.
        let per_event = (size_of::<Event>() + 64 * size_of::<ApiArg>() + 2) as u64;
        assert!(
            per_event > 3 * line.len() as u64,
            "{per_event} vs {}",
            line.len()
        );
        let chunks = vec![(Tag::EVNT, FLAG_CRITICAL, events.into_bytes())];
        let bytes = golden::assemble(
            golden::HEADER,
            &chunks,
            golden::EMPTY_TOTALS,
            golden::STATEMENT,
        );
        let all = open(&bytes);
        assert_eq!(all.events().len(), lines);
        assert_eq!(all.decoded_bytes(), lines as u64 * per_event);
        assert!(limit_reached(&all).is_empty());

        let limits = Limits {
            decoded_bytes: 10 * per_event + per_event / 2,
            ..Limits::default()
        };
        let trace = open_with(&bytes, limits);
        assert!(trace.is_complete());
        assert_eq!(trace.events().len(), 10);
        assert_eq!(trace.decoded_bytes(), 10 * per_event);
        assert_eq!(
            limit_reached(&trace),
            [(LimitKind::DecodedBytes, limits.decoded_bytes, 90)]
        );

        // Every kind of record is charged: with a one-byte budget nothing is
        // kept, END still verifies, and all 15 records of the golden are
        // counted as dropped.
        let tiny = Limits {
            decoded_bytes: 1,
            ..Limits::default()
        };
        let trace = open_with(FIXTURE, tiny);
        assert!(trace.is_complete());
        assert!(trace.modules().is_empty() && trace.threads().is_empty());
        assert!(trace.events().is_empty() && trace.coverage_records().is_empty());
        assert!(trace.steps().is_empty() && trace.blobs().next().is_none());
        assert!(trace.instrumentation().is_empty() && trace.recorded_diagnostics().is_empty());
        assert_eq!(trace.decoded_bytes(), 0);
        assert_eq!(limit_reached(&trace), [(LimitKind::DecodedBytes, 1, 15)]);

        // The budget admits exactly what it reports: one byte less than the
        // golden needs drops its last record, the DIAG note.
        let total = open(FIXTURE).decoded_bytes();
        let exact = open_with(
            FIXTURE,
            Limits {
                decoded_bytes: total,
                ..Limits::default()
            },
        );
        assert!(exact.diagnostics().is_empty());
        let short = open_with(
            FIXTURE,
            Limits {
                decoded_bytes: total - 1,
                ..Limits::default()
            },
        );
        assert!(short.recorded_diagnostics().is_empty());
        assert_eq!(short.instrumentation().len(), 2);
        assert_eq!(
            limit_reached(&short),
            [(LimitKind::DecodedBytes, total - 1, 1)]
        );
    }

    #[test]
    fn the_chunk_table_is_capped_and_says_so() {
        let limits = Limits {
            chunks: 4,
            ..Limits::default()
        };
        let trace = open_with(FIXTURE, limits);
        // Chunks past the table are still read: every record is kept and END
        // is verified.
        assert!(trace.is_complete());
        assert_eq!(trace.chunks().len(), 4);
        assert_eq!(trace.chunks()[3].tag, Tag::COVR);
        assert_eq!(trace.steps().len(), 1);
        assert_eq!(trace.recorded_diagnostics().len(), 1);
        assert!(trace.statement().is_some());
        assert_eq!(
            trace.diagnostics(),
            [ReadDiagnostic::LimitReached {
                limit: LimitKind::Chunks,
                value: 4,
                dropped: 5
            }]
        );
        assert_eq!(
            trace.diagnostics()[0].to_string(),
            "chunks limit of 4 reached; 5 further chunks were read but not listed"
        );

        // The review's shape: empty chunks cost 16 bytes of file each and,
        // before the cap, one table entry each.
        let empty = 100_000;
        let chunks = vec![(Tag::DIAG, 0, Vec::new()); empty];
        let bytes = golden::assemble(
            golden::HEADER,
            &chunks,
            golden::EMPTY_TOTALS,
            golden::STATEMENT,
        );
        let trace = open(&bytes);
        let cap = Limits::default().chunks;
        assert!(trace.is_complete());
        assert_eq!(trace.chunks().len(), cap);
        assert_eq!(
            limit_reached(&trace),
            [(LimitKind::Chunks, cap as u64, (empty + 1 - cap) as u64)]
        );
    }

    #[test]
    fn header_budgets_do_not_limit_the_reader() {
        // Master plan C9: budgets come from the caller, never the header.
        let header = golden::HEADER.replace(
            r#""budgets":{"steps":200000,"events":1000000,"wall_clock_ms":30000}"#,
            r#""budgets":{"steps":0,"events":1,"wall_clock_ms":0}"#,
        );
        assert_ne!(header, golden::HEADER);
        let trace = open(&golden::assemble(
            &header,
            &golden::data_chunks(),
            golden::TOTALS,
            golden::STATEMENT,
        ));
        assert!(trace.is_complete());
        assert_eq!(trace.header().budgets.events, Some(1));
        assert_eq!(trace.events().len(), 6);
        assert_eq!(trace.steps().len(), 1);
        assert!(trace.diagnostics().is_empty(), "{:?}", trace.diagnostics());
    }

    #[test]
    fn coverage_by_module_digest() {
        let trace = open(FIXTURE);
        let parts = golden::parts();
        let file = parts.modules[0].file_sha256.unwrap();
        assert_eq!(trace.coverage(&file), parts.coverage);
        assert!(trace.coverage(&Sha256Digest([0; 32])).is_empty());
        let blob = Sha256Digest::of(golden::BLOB);
        assert_eq!(trace.blob(&blob), Some(golden::BLOB));
    }
}
