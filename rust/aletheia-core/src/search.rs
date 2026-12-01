//! Bounded search over the file bytes of an analysis snapshot.

mod bytes;
mod text;

use crate::{analysis::AnalysisSnapshot, cancellation::Cancellation, image, pe};
use serde::{Deserialize, Serialize};
use std::{
    ops::Range,
    time::{Duration, Instant},
};

const CHUNK_BYTES: usize = 64 * 1024;
const MAX_HITS: usize = 100_000;
const MAX_DEADLINE: Duration = Duration::from_secs(120);
const MAX_PREVIEW_BYTES: usize = 32;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    #[default]
    File,
    /// The file-backed portion of every load mapping, including PE headers.
    MappedImage,
    ExecutableSections,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Encoding {
    Ascii,
    Utf16Le,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Query {
    Bytes {
        #[serde(default)]
        scope: Scope,
        pattern: String,
    },
    Text {
        #[serde(default)]
        scope: Scope,
        needle: String,
        encodings: Vec<Encoding>,
        #[serde(default)]
        case_insensitive: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Budget {
    pub max_hits: usize,
    pub timeout: Duration,
}

impl Default for Budget {
    fn default() -> Self {
        Self {
            max_hits: 1_000,
            timeout: Duration::from_secs(10),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum StopReason {
    #[serde(rename = "search.budget.hits")]
    HitLimit,
    #[serde(rename = "search.budget.deadline")]
    Deadline,
    #[serde(rename = "search.cancelled")]
    Cancelled,
    #[serde(rename = "search.query.invalid")]
    InvalidQuery,
    #[serde(rename = "search.scope.no_image")]
    InvalidScope,
}

impl StopReason {
    pub fn code(self) -> &'static str {
        match self {
            Self::HitLimit => "search.budget.hits",
            Self::Deadline => "search.budget.deadline",
            Self::Cancelled => "search.cancelled",
            Self::InvalidQuery => "search.query.invalid",
            Self::InvalidScope => "search.scope.no_image",
        }
    }

    fn message(self) -> &'static str {
        match self {
            Self::HitLimit => "Search reached its hit limit.",
            Self::Deadline => "Search reached its deadline.",
            Self::Cancelled => "Search was canceled.",
            Self::InvalidQuery => "Invalid search query.",
            Self::InvalidScope => "This scope requires a valid mapped image.",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Hit {
    pub file_offset: usize,
    pub length: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encoding: Option<Encoding>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rva: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none", serialize_with = "hex_va")]
    pub va: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub function_entry: Option<u32>,
    pub preview: Vec<u8>,
}

fn hex_va<S: serde::Serializer>(address: &Option<u64>, serializer: S) -> Result<S::Ok, S::Error> {
    match address {
        Some(address) => serializer.serialize_str(&format!("{address:#x}")),
        None => serializer.serialize_none(),
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Coverage {
    /// Unique file bytes considered as match starts. Partial scans count
    /// only their completed ranges and the verified prefix of the last chunk.
    pub bytes_scanned: usize,
    pub instructions_decoded: usize,
    pub functions_traversed: usize,
    pub functions_lifted: usize,
    pub unknown_ops: usize,
    pub linear_sweep: bool,
    pub index_used: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Diagnostic {
    pub code: &'static str,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Producer {
    pub name: &'static str,
    pub version: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    pub format: &'static str,
    pub schema_version: u32,
    pub producer: Producer,
    pub hits: Vec<Hit>,
    pub complete: bool,
    pub stop_reason: Option<StopReason>,
    pub coverage: Coverage,
    pub diagnostics: Vec<Diagnostic>,
}

impl Report {
    fn new() -> Self {
        Self {
            format: "aletheia-search",
            schema_version: 1,
            producer: Producer {
                name: "aletheia-core",
                version: env!("CARGO_PKG_VERSION"),
            },
            hits: Vec::new(),
            complete: true,
            stop_reason: None,
            coverage: Coverage::default(),
            diagnostics: Vec::new(),
        }
    }

    fn stop(&mut self, reason: StopReason, message: &str) {
        self.complete = false;
        self.stop_reason = Some(reason);
        self.diagnostics.push(Diagnostic {
            code: reason.code(),
            message: message.into(),
        });
    }
}

struct Control<'a> {
    cancel: Cancellation<'a>,
    start: Instant,
    timeout: Duration,
}

impl Control<'_> {
    fn check(&self) -> Result<(), StopReason> {
        self.cancel.check().map_err(|_| StopReason::Cancelled)?;
        if self.start.elapsed() >= self.timeout {
            return Err(StopReason::Deadline);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct Match {
    start: usize,
    length: usize,
}

enum Matcher {
    Bytes(bytes::Pattern),
    Text(text::Pattern),
}

impl Matcher {
    fn max_length(&self) -> usize {
        match self {
            Self::Bytes(pattern) => pattern.len(),
            Self::Text(pattern) => pattern.max_length(),
        }
    }

    fn encoding(&self) -> Option<Encoding> {
        match self {
            Self::Bytes(_) => None,
            Self::Text(pattern) => Some(pattern.encoding),
        }
    }

    fn find(
        &self,
        window: &[u8],
        from: usize,
        starts: usize,
        control: &Control<'_>,
    ) -> Result<Option<Match>, StopReason> {
        match self {
            Self::Bytes(pattern) => pattern.find(window, from, starts, control),
            Self::Text(pattern) => pattern.find(window, from, starts, control),
        }
    }
}

pub fn run(
    snapshot: &AnalysisSnapshot,
    query: &Query,
    budget: &Budget,
    cancel: Cancellation<'_>,
) -> Report {
    let control = Control {
        cancel,
        start: Instant::now(),
        timeout: budget.timeout.min(MAX_DEADLINE),
    };
    let mut report = Report::new();
    if let Err(reason) = control.check() {
        report.stop(reason, reason.message());
        return report;
    }
    let (scope, matchers) = match query {
        Query::Bytes { scope, pattern } => (
            *scope,
            bytes::Pattern::parse(pattern).map(|pattern| vec![Matcher::Bytes(pattern)]),
        ),
        Query::Text {
            scope,
            needle,
            encodings,
            case_insensitive,
        } => (
            *scope,
            text::compile(needle, encodings, *case_insensitive)
                .map(|patterns| patterns.into_iter().map(Matcher::Text).collect()),
        ),
    };
    let matchers = match matchers {
        Ok(matchers) => matchers,
        Err(message) => {
            report.stop(StopReason::InvalidQuery, message);
            return report;
        }
    };
    let raw = snapshot
        .file_bytes(0..snapshot.byte_len())
        .unwrap_or_default();
    let mapped = if snapshot.pe.ok {
        Image::Pe(&snapshot.pe)
    } else if let Ok(Some(images)) = snapshot.portable_images() {
        Image::Portable(images.images())
    } else {
        Image::Unknown
    };
    let Some(ranges) = ScanRanges::new(scope, &mapped, raw.len()) else {
        report.stop(StopReason::InvalidScope, StopReason::InvalidScope.message());
        return report;
    };
    let scanner = Scanner {
        raw,
        mapped,
        ranges,
        matchers: &matchers,
        control,
        max_hits: budget.max_hits.min(MAX_HITS),
    };
    if let Err(reason) = scanner.scan(&mut report) {
        report.stop(reason, reason.message());
    }
    report
}

struct Scanner<'a, 'c> {
    raw: &'a [u8],
    mapped: Image<'a>,
    ranges: ScanRanges,
    matchers: &'a [Matcher],
    control: Control<'c>,
    max_hits: usize,
}

impl Scanner<'_, '_> {
    fn scan(&self, report: &mut Report) -> Result<(), StopReason> {
        if self.max_hits == 0 {
            return Err(StopReason::HitLimit);
        }
        let lookahead = self
            .matchers
            .iter()
            .map(Matcher::max_length)
            .max()
            .unwrap_or(1)
            - 1;
        for range in &self.ranges.combined {
            for start in (range.start..range.end).step_by(CHUNK_BYTES) {
                self.control.check()?;
                let end = start.saturating_add(CHUNK_BYTES).min(range.end);
                let window_end = end.saturating_add(lookahead).min(range.end);
                let mut scanned = 0;
                let result = self.chunk(
                    start,
                    end - start,
                    &self.raw[start..window_end],
                    &mut scanned,
                    report,
                );
                report.coverage.bytes_scanned += scanned;
                result?;
            }
        }
        self.control.check()
    }

    fn chunk(
        &self,
        offset: usize,
        starts: usize,
        window: &[u8],
        scanned: &mut usize,
        report: &mut Report,
    ) -> Result<(), StopReason> {
        let mut pending = self
            .matchers
            .iter()
            .map(|matcher| matcher.find(window, 0, starts, &self.control))
            .collect::<Result<Vec<_>, _>>()?;
        while let Some((index, found)) = pending
            .iter()
            .copied()
            .enumerate()
            .filter_map(|(index, found)| found.map(|found| (index, found)))
            .min_by_key(|&(index, found)| (found.start, index))
        {
            self.control.check()?;
            let start = offset + found.start;
            let end = start + found.length;
            *scanned = found.start + 1;
            self.emit(report, start..end, self.matchers[index].encoding())?;
            pending[index] =
                self.matchers[index].find(window, found.start + 1, starts, &self.control)?;
        }
        *scanned = starts;
        Ok(())
    }

    fn emit(
        &self,
        report: &mut Report,
        matched: Range<usize>,
        encoding: Option<Encoding>,
    ) -> Result<(), StopReason> {
        if !self.ranges.contains(&matched) {
            return Ok(());
        }
        let (rva, va) = self.mapped.addresses(self.raw, &matched);
        let preview_end = matched.start + matched.len().min(MAX_PREVIEW_BYTES);
        let preview = self.raw[matched.start..preview_end].to_vec();
        report.hits.push(Hit {
            file_offset: matched.start,
            length: matched.len(),
            encoding,
            rva,
            va,
            function_entry: None,
            preview,
        });
        if report.hits.len() == self.max_hits {
            return Err(StopReason::HitLimit);
        }
        Ok(())
    }
}

enum Image<'a> {
    Pe(&'a pe::PeInfo),
    Portable(&'a [image::Image]),
    Unknown,
}

impl Image<'_> {
    fn addresses(&self, raw: &[u8], matched: &Range<usize>) -> (Option<u32>, Option<u64>) {
        match self {
            Self::Pe(pe) => {
                let rva = pe_rva(raw, pe, matched);
                let va = rva.and_then(|rva| pe.image_base.checked_add(u64::from(rva)));
                (rva, va)
            }
            Self::Portable(images) => {
                // A universal image owns disjoint file slices. Do not assign
                // an address when a match enters more than one slice.
                let mut owners = images.iter().filter(|image| {
                    let span = image.file_span();
                    span.offset < matched.end as u64
                        && (matched.start as u64) < span.offset.saturating_add(span.length)
                });
                let va = owners.next().and_then(|owner| {
                    if owners.next().is_some() {
                        return None;
                    }
                    owner.address_at(matched.start as u64, matched.len() as u64)
                });
                (None, va)
            }
            Self::Unknown => (None, None),
        }
    }
}

fn pe_rva(raw: &[u8], pe: &pe::PeInfo, matched: &Range<usize>) -> Option<u32> {
    if matched.start < pe.size_of_headers as usize {
        return None;
    }
    let mut owners = pe.sections.iter().filter(|section| {
        let Some(range) = file_range(section.raw_ptr.into(), section.raw_size.into(), raw.len())
        else {
            return false;
        };
        range.start < matched.end && matched.start < range.end
    });
    let owner = owners.next()?;
    if owners.next().is_some() {
        return None;
    }
    let start = owner.raw_ptr as usize;
    let end = start.checked_add(mapped_pe_size(pe, owner) as usize)?;
    if matched.start < start || matched.end > end {
        return None;
    }
    let rva = owner
        .vaddr
        .checked_add(u32::try_from(matched.start - start).ok()?)?;
    (pe::codeview::mapped_offset(raw, pe, rva, matched.len())? == matched.start).then_some(rva)
}

fn mapped_pe_size(pe: &pe::PeInfo, section: &pe::Section) -> u32 {
    if pe.size_of_image == 0 {
        section.raw_size
    } else {
        section
            .raw_size
            .min(pe.size_of_image.saturating_sub(section.vaddr))
    }
}

fn file_range(start: u64, length: u64, file_len: usize) -> Option<Range<usize>> {
    let start = usize::try_from(start).ok()?;
    let length = usize::try_from(length).ok()?;
    let end = start.checked_add(length)?;
    (start < end && end <= file_len).then_some(start..end)
}

struct ScanRanges {
    combined: Vec<Range<usize>>,
    starts: Vec<usize>,
    limits: Vec<usize>,
}

impl ScanRanges {
    fn new(scope: Scope, image: &Image<'_>, file_len: usize) -> Option<Self> {
        let mut ranges = Vec::new();
        match (scope, image) {
            (Scope::File, _) => {
                if file_len != 0 {
                    ranges.push(0..file_len);
                }
            }
            (_, Image::Pe(pe)) => {
                let headers = (pe.size_of_headers as usize).min(file_len);
                if scope == Scope::MappedImage && headers != 0 {
                    ranges.push(0..headers);
                }
                ranges.extend(
                    pe.sections
                        .iter()
                        .filter(|section| scope == Scope::MappedImage || section.executable)
                        .filter_map(|section| {
                            file_range(
                                section.raw_ptr.into(),
                                mapped_pe_size(pe, section).into(),
                                file_len,
                            )
                        }),
                );
            }
            (_, Image::Portable(images)) => {
                ranges.extend(
                    images
                        .iter()
                        .flat_map(|image| image.segments())
                        .filter(|segment| scope == Scope::MappedImage || segment.executable)
                        .filter_map(|segment| {
                            file_range(segment.file.offset, segment.file.length, file_len)
                        }),
                );
            }
            (_, Image::Unknown) => return None,
        }
        ranges.sort_unstable_by_key(|range| (range.start, range.end));
        let mut combined: Vec<Range<usize>> = Vec::new();
        let mut starts = Vec::with_capacity(ranges.len());
        let mut limits = Vec::with_capacity(ranges.len());
        let mut furthest = 0;
        for range in ranges {
            starts.push(range.start);
            furthest = furthest.max(range.end);
            limits.push(furthest);
            if let Some(last) = combined.last_mut().filter(|last| range.start <= last.end) {
                last.end = last.end.max(range.end);
            } else {
                combined.push(range);
            }
        }
        Some(Self {
            combined,
            starts,
            limits,
        })
    }

    fn contains(&self, matched: &Range<usize>) -> bool {
        // Coalescing prevents double-counting physical bytes from aliased
        // mappings. Each reported match still fits one original range.
        let index = self.starts.partition_point(|&start| start <= matched.start);
        index != 0 && matched.end <= self.limits[index - 1]
    }
}
