//! Indicators of compromise with byte and instruction provenance (suite
//! plan T11 §4.4, package T11-P2).
//!
//! [`extract`] reads the strings of a `pe_triage` report, re-reads each one
//! from its full file span in the pinned snapshot (never from the
//! 256-character preview), and classifies the text with [`classify`]. The
//! CodeView RSDS record adds its full PDB path. Each IOC has a normalized
//! value, a defanged display, context tags, a rank, and up to
//! [`MAX_PROVENANCE`] provenance entries (with a total): the source, the
//! exact span of the value, the code references to the containing string,
//! and the referencing function.
//!
//! Tags come from spans and values, never from guesses about intent:
//! `referenced_by_code` when the triage reference scan found a reference to
//! a containing string, `no_reference_found` when it found none within its
//! reported coverage (not proof the value is unused), `in_manifest`,
//! `in_version_info`, `in_certificate`, and `in_overlay` from PE metadata
//! spans, and `reserved_range` for documentation and private network
//! values. Values are tagged and ranked, never dropped for their tags.
//!
//! The coverage block repeats the input coverage (the reference scan and the
//! triage warnings) and adds this pass's own limits, so a partial scan is
//! visible. The module does no I/O and never panics on a malformed or
//! mismatched report: spans that do not decode to the reported text are
//! counted and skipped.

pub mod classify;

use crate::analysis::AnalysisSnapshot;
use crate::cancellation::{Cancellation, Cancelled};
use crate::pe::codeview::Rsds;
use crate::pe::metadata::{self, ResourceKey, Span};
use crate::triage::{self, Encoding, FoundString, ReferenceScan, References};
use classify::Match;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

/// Most distinct IOCs one report holds.
pub const MAX_IOCS: usize = 8192;
/// Provenance entries kept per IOC; `provenance_total` counts them all.
pub const MAX_PROVENANCE: usize = 8;
/// Largest per-string re-read a budget may request, in file bytes.
pub const MAX_STRING_BYTES: usize = 1024 * 1024;
/// Largest total re-read a budget may request, in file bytes.
pub const MAX_TOTAL_BYTES: usize = 256 * 1024 * 1024;
/// Input warnings copied into the coverage block.
pub const MAX_INPUT_WARNINGS: usize = 64;
const MAX_WARNINGS: usize = 32;
/// Characters in a triage string's preview (`triage::strings`).
const PREVIEW_CHARACTERS: usize = 256;
/// `RT_VERSION` and `RT_MANIFEST`.
const RT_VERSION: u32 = 16;
const RT_MANIFEST: u32 = 24;
/// `RSDS`, the 16-byte GUID, and the age precede the PDB path.
const RSDS_PATH_OFFSET: usize = 24;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IocKind {
    Url,
    Domain,
    Ipv4,
    Ipv6,
    Email,
    RegistryKey,
    /// Includes NT forms such as `\Device\…` and `\??\…`.
    FilePath,
    NamedPipe,
    /// A kernel object name in a mutex namespace; events and sections share it.
    MutexCandidate,
    PdbPath,
    HashLiteral,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tag {
    ReferencedByCode,
    /// No reference within the reported `ReferenceScan` coverage.
    NoReferenceFound,
    InManifest,
    InVersionInfo,
    InCertificate,
    InOverlay,
    ReservedRange,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    /// A printable ASCII run from the triage string scan.
    AsciiString,
    /// A UTF-16LE run of ASCII-range characters from the triage string scan.
    Utf16leString,
    /// The PDB path in the CodeView RSDS record.
    Codeview,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provenance {
    pub source: Source,
    /// The exact bytes of this occurrence of the value.
    pub span: Span,
    /// Function of the first reference, when the scan attributed one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function_rva: Option<u32>,
    /// References to the containing string (they target its start).
    #[serde(flatten)]
    pub references: References,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ioc {
    pub kind: IocKind,
    /// Normalized value (see [`classify::Match::value`]).
    pub value: String,
    pub defanged: String,
    pub tags: Vec<Tag>,
    /// Higher first: 100, plus 100 when referenced by code, minus 50 for a
    /// reserved range, minus 60 when it lies in a manifest, version
    /// resource, or certificate.
    pub rank: u16,
    pub provenance: Vec<Provenance>,
    pub provenance_total: usize,
}

/// Inputs beside the snapshot. Only `triage` is required.
#[derive(Debug, Clone, Copy)]
pub struct IocInputs<'a> {
    pub triage: &'a triage::Report,
    /// Supplies the manifest, version, certificate, and overlay spans, and
    /// the CodeView record when `codeview` is `None`.
    pub metadata: Option<&'a metadata::Report>,
    pub codeview: Option<&'a Rsds>,
    /// Slot for T18's `aletheia.strings` report. It is not read yet; passing
    /// one adds a warning.
    pub recovered_strings: Option<&'a crate::strings::Report>,
}

impl<'a> IocInputs<'a> {
    pub fn new(triage: &'a triage::Report) -> Self {
        Self {
            triage,
            metadata: None,
            codeview: None,
            recovered_strings: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct IocBudget {
    /// At most [`MAX_IOCS`].
    pub max_iocs: usize,
    /// File bytes re-read per string, at most [`MAX_STRING_BYTES`]. A longer
    /// string is classified over this prefix, and a value whose untrimmed
    /// text reaches the cut is dropped because it may be incomplete.
    pub max_string_bytes: usize,
    /// File bytes re-read in total, at most [`MAX_TOTAL_BYTES`].
    pub max_total_bytes: usize,
}

impl Default for IocBudget {
    fn default() -> Self {
        Self {
            max_iocs: MAX_IOCS,
            max_string_bytes: 64 * 1024,
            max_total_bytes: 32 * 1024 * 1024,
        }
    }
}

impl IocBudget {
    pub fn validate(&self) -> Result<(), Error> {
        for (field, value, limit) in [
            ("max_iocs", self.max_iocs, MAX_IOCS),
            ("max_string_bytes", self.max_string_bytes, MAX_STRING_BYTES),
            ("max_total_bytes", self.max_total_bytes, MAX_TOTAL_BYTES),
        ] {
            if value > limit {
                return Err(Error::Budget {
                    field,
                    value,
                    limit,
                });
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Coverage {
    /// The triage report's reference scan, repeated.
    pub reference_scan: ReferenceScan,
    /// The first [`MAX_INPUT_WARNINGS`] triage warnings, repeated (string
    /// and reference scan limits appear here).
    pub input_warnings: Vec<String>,
    pub input_warnings_total: usize,
    pub strings_reported: usize,
    pub strings_examined: usize,
    /// Classified over a prefix because of `max_string_bytes`.
    pub strings_cut: usize,
    /// Spans outside the file or whose bytes do not decode to the preview.
    pub strings_unreadable: usize,
    /// Not read because `max_total_bytes` was spent.
    pub strings_skipped: usize,
    pub bytes_examined: usize,
    /// Values dropped because the text read for them, before trimming,
    /// reached a cut ([`classify::Match::extent_end`]).
    pub values_at_cut: usize,
    pub occurrences: usize,
    /// Occurrences of new values dropped after `max_iocs` was reached.
    pub occurrences_omitted: usize,
    pub ioc_limit_reached: bool,
    pub metadata: bool,
    pub codeview: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IocReport {
    /// Ordered by rank (highest first), then kind, then value.
    pub iocs: Vec<Ioc>,
    pub coverage: Coverage,
    pub warnings: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Cancelled(#[from] Cancelled),
    #[error("IOC budget {field} is {value}; the limit is {limit}")]
    Budget {
        field: &'static str,
        value: usize,
        limit: usize,
    },
}

/// Classify the strings of `inputs.triage` and the CodeView PDB path of
/// `snapshot` into IOCs. `inputs` must describe `snapshot`; strings whose
/// spans do not decode to their preview there are counted and skipped.
pub fn extract(
    snapshot: &AnalysisSnapshot,
    inputs: &IocInputs<'_>,
    budget: &IocBudget,
    cancel: Cancellation<'_>,
) -> Result<IocReport, Error> {
    budget.validate()?;
    cancel.check()?;
    let triage = inputs.triage;
    let codeview = inputs
        .codeview
        .or_else(|| inputs.metadata.and_then(|report| report.codeview.as_ref()));
    let mut state = State {
        iocs: BTreeMap::new(),
        max_iocs: budget.max_iocs,
        regions: Regions::new(inputs.metadata),
        warnings: Warnings::default(),
        coverage: Coverage {
            reference_scan: triage.reference_scan.clone(),
            input_warnings: triage
                .warnings
                .iter()
                .take(MAX_INPUT_WARNINGS)
                .cloned()
                .collect(),
            input_warnings_total: triage.warnings.len(),
            strings_reported: triage.strings.len(),
            metadata: inputs.metadata.is_some(),
            codeview: codeview.is_some(),
            ..Coverage::default()
        },
    };
    if inputs.recovered_strings.is_some() {
        state.warnings.push(
            "T18 recovered strings are not read yet; IOCs come from the triage strings only."
                .into(),
        );
    }
    let mut remaining = budget.max_total_bytes;
    for found in &triage.strings {
        cancel.check()?;
        // A cap below one code unit (a zero budget, or one byte left for a
        // UTF-16 string) reads nothing: the string is skipped, not unreadable.
        let cap = budget.max_string_bytes.min(remaining);
        if cap < code_unit(found.encoding) {
            state.coverage.strings_skipped += 1;
            continue;
        }
        let Some(read) = reread(snapshot, found, cap) else {
            state.coverage.strings_unreadable += 1;
            state.warnings.push(format!(
                "The string at file offset {:#x} does not decode to its preview in this snapshot.",
                found.span.file_offset
            ));
            continue;
        };
        remaining -= read.bytes;
        state.coverage.bytes_examined += read.bytes;
        state.coverage.strings_examined += 1;
        if read.cut {
            state.coverage.strings_cut += 1;
        }
        let (source, width) = match found.encoding {
            Encoding::Ascii => (Source::AsciiString, 1),
            Encoding::Utf16Le => (Source::Utf16leString, 2),
        };
        for found_value in classify::classify(&read.text) {
            // Trimming may end a value before the cut (`x.` of `x.php`), so
            // the extent the classifier read decides, not the trimmed range.
            if read.cut && found_value.extent_end >= read.text.len() {
                state.coverage.values_at_cut += 1;
                continue;
            }
            let Some(span) = sub_span(found.span, width, &found_value.range) else {
                continue;
            };
            state.record(found_value, source, span, &found.evidence);
        }
    }
    if state.coverage.strings_skipped > 0 {
        state.warnings.push(format!(
            "IOC extraction's re-read budget ({} bytes per string, {} in total) left {} strings unread.",
            budget.max_string_bytes, budget.max_total_bytes, state.coverage.strings_skipped
        ));
    }
    if let Some(rsds) = codeview {
        cancel.check()?;
        match codeview_path(snapshot, rsds) {
            Some((span, path)) => state.record(
                Match {
                    kind: IocKind::PdbPath,
                    range: 0..path.len(),
                    extent_end: path.len(),
                    value: path,
                    reserved: false,
                },
                Source::Codeview,
                span,
                &References::default(),
            ),
            None => state.warnings.push(
                "The CodeView record's PDB path is not readable UTF-8 within the record.".into(),
            ),
        }
    }
    if state.coverage.ioc_limit_reached {
        state.warnings.push(format!(
            "IOC extraction reached its {}-IOC budget; {} occurrences of further values were omitted.",
            budget.max_iocs, state.coverage.occurrences_omitted
        ));
    }
    cancel.check()?;
    Ok(state.finish())
}

struct Reread {
    text: String,
    /// File bytes read.
    bytes: usize,
    cut: bool,
}

/// Decode a triage string from its file span, capped at `cap` bytes. The
/// decoded prefix must equal the report's preview, so a report from another
/// file is not attributed to this one.
fn reread(snapshot: &AnalysisSnapshot, found: &FoundString, cap: usize) -> Option<Reread> {
    let width = code_unit(found.encoding);
    let size = found.span.size;
    // The triage preview holds the first PREVIEW_CHARACTERS characters, so
    // an empty or short preview cannot vouch for the span.
    if size == 0
        || !size.is_multiple_of(width)
        || found.text.len() != (size / width).min(PREVIEW_CHARACTERS)
    {
        return None;
    }
    let take = size.min(cap - cap % width);
    if take == 0 {
        return None;
    }
    let start = found.span.file_offset;
    let bytes = snapshot.file_bytes(start..start.checked_add(take)?)?;
    let text = match found.encoding {
        Encoding::Ascii => bytes
            .iter()
            .all(|byte| (0x20..=0x7e).contains(byte))
            .then(|| bytes.iter().map(|&byte| char::from(byte)).collect())?,
        Encoding::Utf16Le => bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&[low, high]| {
                ((0x20..=0x7e).contains(&low) && high == 0).then_some(char::from(low))
            })
            .collect::<Option<String>>()?,
    };
    let preview = found.text.as_bytes();
    let common = preview.len().min(text.len());
    (text.as_bytes()[..common] == preview[..common]).then_some(Reread {
        text,
        bytes: take,
        cut: take < size,
    })
}

/// Bytes per decoded character.
fn code_unit(encoding: Encoding) -> usize {
    match encoding {
        Encoding::Ascii => 1,
        Encoding::Utf16Le => 2,
    }
}

/// The span of `range` (characters of a decoded string) inside `span`. Each
/// decoded character is one code unit of `width` bytes.
fn sub_span(span: Span, width: usize, range: &Range<usize>) -> Option<Span> {
    let offset = range.start.checked_mul(width)?;
    let size = range.len().checked_mul(width)?;
    let rva = match span.rva {
        Some(rva) => Some(rva.checked_add(u32::try_from(offset).ok()?)?),
        None => None,
    };
    Some(Span {
        rva,
        file_offset: span.file_offset.checked_add(offset)?,
        size,
    })
}

/// The full PDB path of an RSDS record (the parsed `name` keeps only the
/// file name) and its span.
fn codeview_path(snapshot: &AnalysisSnapshot, rsds: &Rsds) -> Option<(Span, String)> {
    let start = rsds.file_offset.checked_add(RSDS_PATH_OFFSET)?;
    let record_end = rsds.file_offset.checked_add(rsds.record_size)?;
    let end = record_end.min(start.checked_add(classify::MAX_VALUE_BYTES + 1)?);
    let bytes = snapshot.file_bytes(start..end.max(start))?;
    let length = bytes.iter().position(|&byte| byte == 0)?;
    let path = std::str::from_utf8(&bytes[..length]).ok()?;
    if path.is_empty() || path.chars().any(char::is_control) {
        return None;
    }
    let rva = match rsds.record_rva {
        Some(rva) => Some(rva.checked_add(RSDS_PATH_OFFSET as u32)?),
        None => None,
    };
    Some((
        Span {
            rva,
            file_offset: start,
            size: length,
        },
        path.to_owned(),
    ))
}

/// File ranges of each span-based tag, sorted and merged.
#[derive(Default)]
struct Regions {
    tags: Vec<(Tag, Vec<Range<usize>>)>,
}

impl Regions {
    fn new(metadata: Option<&metadata::Report>) -> Self {
        let Some(metadata) = metadata else {
            return Self::default();
        };
        let range = |span: &Span| {
            span.file_offset
                .checked_add(span.size)
                .map(|end| span.file_offset..end)
        };
        let resources = |kind: u32| {
            metadata
                .resources
                .iter()
                .filter(move |resource| resource.path.first() == Some(&ResourceKey::Id(kind)))
                .filter_map(|resource| resource.payload.as_ref().and_then(range))
                .collect::<Vec<_>>()
        };
        let tags = [
            (Tag::InManifest, resources(RT_MANIFEST)),
            (Tag::InVersionInfo, resources(RT_VERSION)),
            (
                Tag::InCertificate,
                metadata
                    .authenticode
                    .iter()
                    .filter_map(|authenticode| range(&authenticode.table))
                    .collect(),
            ),
            (
                Tag::InOverlay,
                metadata
                    .overlay
                    .iter()
                    .filter_map(|overlay| range(&overlay.span))
                    .collect(),
            ),
        ]
        .into_iter()
        .map(|(tag, ranges)| (tag, merge(ranges)))
        .collect();
        Self { tags }
    }

    fn tags(&self, span: &Span) -> impl Iterator<Item = Tag> + '_ {
        let start = span.file_offset;
        let end = start.saturating_add(span.size.max(1));
        self.tags.iter().filter_map(move |(tag, ranges)| {
            let index = ranges.partition_point(|range| range.end <= start);
            ranges
                .get(index)
                .is_some_and(|range| range.start < end)
                .then_some(*tag)
        })
    }
}

fn merge(mut ranges: Vec<Range<usize>>) -> Vec<Range<usize>> {
    ranges.retain(|range| !range.is_empty());
    ranges.sort_by_key(|range| (range.start, range.end));
    let mut merged: Vec<Range<usize>> = Vec::with_capacity(ranges.len());
    for range in ranges {
        match merged.last_mut() {
            Some(last) if range.start <= last.end => last.end = last.end.max(range.end),
            _ => merged.push(range),
        }
    }
    merged
}

struct Pending {
    reserved: bool,
    referenced: bool,
    from_string: bool,
    tags: BTreeSet<Tag>,
    provenance: Vec<Provenance>,
    total: usize,
}

struct State {
    iocs: BTreeMap<(IocKind, String), Pending>,
    max_iocs: usize,
    regions: Regions,
    warnings: Warnings,
    coverage: Coverage,
}

impl State {
    fn record(&mut self, found: Match, source: Source, span: Span, references: &References) {
        let len = self.iocs.len();
        let pending = match self.iocs.entry((found.kind, found.value)) {
            std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::btree_map::Entry::Vacant(entry) => {
                if len >= self.max_iocs {
                    self.coverage.ioc_limit_reached = true;
                    self.coverage.occurrences_omitted += 1;
                    return;
                }
                entry.insert(Pending {
                    reserved: found.reserved,
                    referenced: false,
                    from_string: false,
                    tags: BTreeSet::new(),
                    provenance: Vec::new(),
                    total: 0,
                })
            }
        };
        self.coverage.occurrences += 1;
        pending.total += 1;
        pending.referenced |= references.reference_count > 0;
        pending.from_string |= source != Source::Codeview;
        pending.tags.extend(self.regions.tags(&span));
        if pending.provenance.len() < MAX_PROVENANCE {
            pending.provenance.push(Provenance {
                source,
                span,
                function_rva: references
                    .references
                    .iter()
                    .find_map(|reference| reference.function_rva),
                references: references.clone(),
            });
        }
    }

    fn finish(self) -> IocReport {
        let mut iocs = self
            .iocs
            .into_iter()
            .map(|((kind, value), mut pending)| {
                if pending.referenced {
                    pending.tags.insert(Tag::ReferencedByCode);
                } else if pending.from_string {
                    pending.tags.insert(Tag::NoReferenceFound);
                }
                if pending.reserved {
                    pending.tags.insert(Tag::ReservedRange);
                }
                pending
                    .provenance
                    .sort_by_key(|provenance| (provenance.span.file_offset, provenance.source));
                Ioc {
                    defanged: classify::defang(kind, &value),
                    rank: rank(&pending.tags),
                    kind,
                    value,
                    tags: pending.tags.into_iter().collect(),
                    provenance: pending.provenance,
                    provenance_total: pending.total,
                }
            })
            .collect::<Vec<_>>();
        iocs.sort_by(|a, b| {
            b.rank
                .cmp(&a.rank)
                .then(a.kind.cmp(&b.kind))
                .then_with(|| a.value.cmp(&b.value))
        });
        IocReport {
            iocs,
            coverage: self.coverage,
            warnings: self.warnings.finish(),
        }
    }
}

fn rank(tags: &BTreeSet<Tag>) -> u16 {
    let mut rank = 100u16;
    if tags.contains(&Tag::ReferencedByCode) {
        rank += 100;
    }
    if tags.contains(&Tag::ReservedRange) {
        rank -= 50;
    }
    if [Tag::InManifest, Tag::InVersionInfo, Tag::InCertificate]
        .iter()
        .any(|tag| tags.contains(tag))
    {
        rank = rank.saturating_sub(60);
    }
    rank
}

#[derive(Default)]
struct Warnings {
    kept: Vec<String>,
    suppressed: usize,
}

impl Warnings {
    fn push(&mut self, warning: String) {
        if self.kept.len() < MAX_WARNINGS {
            self.kept.push(warning);
        } else {
            self.suppressed += 1;
        }
    }

    fn finish(mut self) -> Vec<String> {
        if self.suppressed > 0 {
            self.kept.push(format!(
                "{} further IOC warnings were suppressed.",
                self.suppressed
            ));
        }
        self.kept
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_pe_builder::{
        CODE, DIR_DEBUG, DIR_RESOURCE, PeBuilder, RDATA, WIN_CERT_TYPE_X509,
    };

    const RDATA_RVA: u32 = 0x2000;
    const LONG_URL_OFFSET: u32 = 0x000;
    const REGISTRY_OFFSET: u32 = 0x200;
    const SENTENCE_OFFSET: u32 = 0x300;
    const MODULE_OFFSET: u32 = 0x380;
    const DECOY_OFFSET: u32 = 0x3a0;
    const DEBUG_OFFSET: u32 = 0x400;
    const RSDS_OFFSET: u32 = 0x440;
    const PDB_PATH: &str = "C:\\build\\ioc\\out.pdb";
    const REGISTRY: &str = "HKCU\\Software\\Example\\Run";
    const SENTENCE: &str = "connect 198.51.100.7:8443 then mail ops@example.org";
    const DECOY: &str = "\\\\.\\pipe\\decoy_pipe";

    fn long_url() -> String {
        format!(
            "https://downloads.example.com/{}/payload.bin",
            "a".repeat(300)
        )
    }

    fn utf16(text: &str) -> Vec<u8> {
        text.bytes().flat_map(|byte| [byte, 0]).collect()
    }

    /// `.text` holds one `lea rcx, [rip+d]` per referenced string and a
    /// `ret`; `.rdata` holds the strings, a debug directory, and an RSDS
    /// record.
    fn sample() -> AnalysisSnapshot {
        let referenced = [
            LONG_URL_OFFSET,
            REGISTRY_OFFSET,
            SENTENCE_OFFSET,
            MODULE_OFFSET,
        ];
        let mut code = Vec::new();
        for offset in referenced {
            let next = 0x1000 + code.len() as u32 + 7;
            code.extend([0x48, 0x8d, 0x0d]);
            code.extend((RDATA_RVA + offset).wrapping_sub(next).to_le_bytes());
        }
        code.push(0xc3);
        let mut rdata = vec![0u8; 0x500];
        let mut put = |offset: u32, bytes: &[u8]| {
            rdata[offset as usize..offset as usize + bytes.len()].copy_from_slice(bytes);
        };
        put(LONG_URL_OFFSET, long_url().as_bytes());
        put(REGISTRY_OFFSET, &utf16(REGISTRY));
        put(SENTENCE_OFFSET, SENTENCE.as_bytes());
        put(MODULE_OFFSET, b"kernel32.dll");
        put(DECOY_OFFSET, DECOY.as_bytes());
        let mut record = b"RSDS".to_vec();
        record.extend(1u8..=16);
        record.extend(1u32.to_le_bytes());
        record.extend(PDB_PATH.as_bytes());
        record.push(0);
        let mut entry = [0u8; 28];
        entry[12..16].copy_from_slice(&2u32.to_le_bytes());
        entry[16..20].copy_from_slice(&(record.len() as u32).to_le_bytes());
        entry[20..24].copy_from_slice(&(RDATA_RVA + RSDS_OFFSET).to_le_bytes());
        put(DEBUG_OFFSET, &entry);
        put(RSDS_OFFSET, &record);
        let mut builder = PeBuilder::pe32_plus();
        let text = builder.section(".text", &code, CODE);
        let data = builder.section(".rdata", &rdata, RDATA);
        assert_eq!(builder.section_rva(data), RDATA_RVA);
        builder
            .entry(text, 0)
            .directory(DIR_DEBUG, data, DEBUG_OFFSET, 28);
        AnalysisSnapshot::from_bytes(builder.build().bytes)
    }

    fn run(snapshot: &AnalysisSnapshot, budget: &IocBudget) -> IocReport {
        let triage = snapshot.pe_triage(Cancellation::NEVER).unwrap();
        let metadata = snapshot.pe_metadata(Cancellation::NEVER).unwrap();
        let inputs = IocInputs {
            metadata: Some(&metadata),
            ..IocInputs::new(&triage)
        };
        extract(snapshot, &inputs, budget, Cancellation::NEVER).unwrap()
    }

    fn find<'a>(report: &'a IocReport, kind: IocKind, value: &str) -> &'a Ioc {
        report
            .iocs
            .iter()
            .find(|ioc| ioc.kind == kind && ioc.value == value)
            .unwrap_or_else(|| panic!("no {kind:?} {value}: {:#?}", report.iocs))
    }

    fn span_text(snapshot: &AnalysisSnapshot, provenance: &Provenance) -> String {
        let span = provenance.span;
        let bytes = snapshot
            .file_bytes(span.file_offset..span.file_offset + span.size)
            .unwrap();
        match provenance.source {
            Source::Utf16leString => bytes.iter().step_by(2).map(|&b| char::from(b)).collect(),
            _ => String::from_utf8(bytes.to_vec()).unwrap(),
        }
    }

    #[test]
    fn synthetic_pe_iocs_carry_spans_references_and_tags() {
        let snapshot = sample();
        let report = run(&snapshot, &IocBudget::default());
        let rdata = snapshot.pe.sections[1].raw_ptr as usize;
        let rdata_offset = |offset: u32| rdata + offset as usize;
        let mut kinds = report
            .iocs
            .iter()
            .map(|ioc| (ioc.kind, ioc.value.as_str(), ioc.tags.clone()))
            .collect::<Vec<_>>();
        kinds.sort();
        let url = long_url();
        let mut expected = vec![
            (
                IocKind::Url,
                url.as_str(),
                vec![Tag::ReferencedByCode, Tag::ReservedRange],
            ),
            (
                IocKind::Ipv4,
                "198.51.100.7",
                vec![Tag::ReferencedByCode, Tag::ReservedRange],
            ),
            (
                IocKind::Email,
                "ops@example.org",
                vec![Tag::ReferencedByCode, Tag::ReservedRange],
            ),
            (
                IocKind::RegistryKey,
                "HKEY_CURRENT_USER\\Software\\Example\\Run",
                vec![Tag::ReferencedByCode],
            ),
            (IocKind::NamedPipe, DECOY, vec![Tag::NoReferenceFound]),
            (IocKind::PdbPath, PDB_PATH, vec![Tag::NoReferenceFound]),
        ];
        expected.sort();
        assert_eq!(kinds, expected);

        // The long URL is recovered from its span, past the 256-character preview.
        let url_ioc = find(&report, IocKind::Url, &url);
        assert!(url.len() > 256);
        assert_eq!(url_ioc.provenance.len(), 1);
        let provenance = &url_ioc.provenance[0];
        assert_eq!(provenance.source, Source::AsciiString);
        assert_eq!(
            provenance.span,
            Span {
                rva: Some(RDATA_RVA + LONG_URL_OFFSET),
                file_offset: rdata_offset(LONG_URL_OFFSET),
                size: url.len(),
            }
        );
        assert_eq!(provenance.references.reference_count, 1);
        assert_eq!(
            provenance.references.references[0].instruction.rva,
            Some(0x1000)
        );
        assert_eq!(provenance.function_rva, Some(0x1000));
        assert_eq!(url_ioc.rank, 150);
        assert_eq!(
            url_ioc.defanged,
            format!(
                "hxxps://downloads[.]example[.]com/{}/payload.bin",
                "a".repeat(300)
            )
        );

        // A wide registry path: the span is in UTF-16 bytes; the value is normalized.
        let registry = find(
            &report,
            IocKind::RegistryKey,
            "HKEY_CURRENT_USER\\Software\\Example\\Run",
        );
        let provenance = &registry.provenance[0];
        assert_eq!(provenance.source, Source::Utf16leString);
        assert_eq!(provenance.span.file_offset, rdata_offset(REGISTRY_OFFSET));
        assert_eq!(provenance.span.size, REGISTRY.len() * 2);
        assert_eq!(span_text(&snapshot, provenance), REGISTRY);
        assert_eq!(
            provenance.references.references[0].instruction.rva,
            Some(0x1007)
        );
        assert_eq!(registry.rank, 200);

        // Values inside a sentence get their own sub-spans; the port is outside.
        for (kind, value) in [
            (IocKind::Ipv4, "198.51.100.7"),
            (IocKind::Email, "ops@example.org"),
        ] {
            let ioc = find(&report, kind, value);
            let provenance = &ioc.provenance[0];
            let column = SENTENCE.find(value).unwrap();
            assert_eq!(
                provenance.span.rva,
                Some(RDATA_RVA + SENTENCE_OFFSET + column as u32)
            );
            assert_eq!(provenance.span.size, value.len());
            assert_eq!(span_text(&snapshot, provenance), value);
            assert_eq!(
                provenance.references.references[0].instruction.rva,
                Some(0x100e)
            );
        }

        // The decoy has no reference within the scan's coverage.
        let decoy = find(&report, IocKind::NamedPipe, DECOY);
        assert_eq!(decoy.provenance[0].references.reference_count, 0);
        assert_eq!(decoy.provenance[0].function_rva, None);
        assert_eq!(decoy.rank, 100);

        // The PDB path is found as a string and in the RSDS record, with its full directory.
        let pdb = find(&report, IocKind::PdbPath, PDB_PATH);
        assert_eq!(pdb.provenance_total, 2);
        let sources = pdb
            .provenance
            .iter()
            .map(|provenance| provenance.source)
            .collect::<Vec<_>>();
        assert_eq!(sources, [Source::AsciiString, Source::Codeview]);
        for provenance in &pdb.provenance {
            assert_eq!(
                provenance.span.rva,
                Some(RDATA_RVA + RSDS_OFFSET + RSDS_PATH_OFFSET as u32)
            );
            assert_eq!(span_text(&snapshot, provenance), PDB_PATH);
        }

        assert!(report.coverage.codeview && report.coverage.metadata);
        assert_eq!(report.coverage.reference_scan.admitted_roots, 1);
        assert_eq!(report.coverage.strings_unreadable, 0);
        assert_eq!(report.coverage.strings_cut, 0);
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        // Rank orders the report.
        assert!(
            report
                .iocs
                .windows(2)
                .all(|pair| pair[0].rank >= pair[1].rank)
        );
    }

    #[test]
    fn manifest_certificate_and_overlay_spans_tag_values() {
        let manifest = b"<assembly><dpiAware xmlns=\"http://schemas.microsoft.com/SMI/2005/WindowsSettings\">true</dpiAware></assembly>";
        let mut builder = PeBuilder::pe32_plus();
        let text = builder.section(".text", &[0xc3], CODE);
        builder
            .entry(text, 0)
            .rcdata(1, manifest)
            .overlay(b"beacon 203.0.113.9 fallback")
            .certificate(
                WIN_CERT_TYPE_X509,
                b"\x01\x02crl http://crl.example.net/ca.crl\x00",
            );
        let mut built = builder.build();
        // Make the resource type RT_MANIFEST instead of RT_RCDATA.
        let rsrc = built.layout.directories[DIR_RESOURCE].unwrap().rva.unwrap();
        built.patch(rsrc + 16, &RT_MANIFEST.to_le_bytes());
        let snapshot = AnalysisSnapshot::from_bytes(built.bytes);
        let metadata = snapshot.pe_metadata(Cancellation::NEVER).unwrap();
        assert_eq!(metadata.resources[0].path[0], ResourceKey::Id(RT_MANIFEST));
        let report = run(&snapshot, &IocBudget::default());

        let manifest_url = find(
            &report,
            IocKind::Url,
            "http://schemas.microsoft.com/SMI/2005/WindowsSettings",
        );
        assert_eq!(manifest_url.tags, [Tag::NoReferenceFound, Tag::InManifest]);
        assert_eq!(manifest_url.rank, 40);
        let overlay = find(&report, IocKind::Ipv4, "203.0.113.9");
        assert_eq!(
            overlay.tags,
            [Tag::NoReferenceFound, Tag::InOverlay, Tag::ReservedRange]
        );
        let crl = find(&report, IocKind::Url, "http://crl.example.net/ca.crl");
        assert_eq!(
            crl.tags,
            [
                Tag::NoReferenceFound,
                Tag::InCertificate,
                Tag::InOverlay,
                Tag::ReservedRange
            ]
        );
        // Without metadata, no span tags apply.
        let triage = snapshot.pe_triage(Cancellation::NEVER).unwrap();
        let bare = extract(
            &snapshot,
            &IocInputs::new(&triage),
            &IocBudget::default(),
            Cancellation::NEVER,
        )
        .unwrap();
        let manifest_url = find(
            &bare,
            IocKind::Url,
            "http://schemas.microsoft.com/SMI/2005/WindowsSettings",
        );
        assert_eq!(manifest_url.tags, [Tag::NoReferenceFound]);
    }

    #[test]
    fn budgets_bound_the_report() {
        let snapshot = sample();
        let report = run(
            &snapshot,
            &IocBudget {
                max_iocs: 2,
                ..IocBudget::default()
            },
        );
        assert_eq!(report.iocs.len(), 2);
        assert!(report.coverage.ioc_limit_reached);
        assert!(report.coverage.occurrences_omitted > 0);
        assert!(
            report
                .warnings
                .iter()
                .any(|warning| warning.contains("2-IOC budget"))
        );

        // A per-string cut drops the URL that runs into it, not the others.
        let cut = run(
            &snapshot,
            &IocBudget {
                max_string_bytes: 64,
                ..IocBudget::default()
            },
        );
        assert!(cut.iocs.iter().all(|ioc| ioc.kind != IocKind::Url));
        assert_eq!(cut.coverage.strings_cut, 1);
        assert_eq!(cut.coverage.values_at_cut, 1);
        find(&cut, IocKind::Email, "ops@example.org");

        // A spent total budget skips later strings.
        let spent = run(
            &snapshot,
            &IocBudget {
                max_total_bytes: 64,
                ..IocBudget::default()
            },
        );
        assert!(spent.coverage.strings_skipped > 0);
        assert!(spent.coverage.bytes_examined <= 64);

        for budget in [
            IocBudget {
                max_iocs: MAX_IOCS + 1,
                ..IocBudget::default()
            },
            IocBudget {
                max_string_bytes: MAX_STRING_BYTES + 1,
                ..IocBudget::default()
            },
            IocBudget {
                max_total_bytes: MAX_TOTAL_BYTES + 1,
                ..IocBudget::default()
            },
        ] {
            let triage = snapshot.pe_triage(Cancellation::NEVER).unwrap();
            assert!(matches!(
                extract(
                    &snapshot,
                    &IocInputs::new(&triage),
                    &budget,
                    Cancellation::NEVER
                ),
                Err(Error::Budget { .. })
            ));
        }
    }

    /// A cut right after punctuation that the classifier trims: the trimmed
    /// value ends one byte before the cut, but the text read for it reaches
    /// the cut, so it may continue past it (`x.` of `x.php`).
    #[test]
    fn values_trimmed_before_a_cut_are_dropped() {
        const URL_LINE: &str = "ops@example.org http://a.example.com/x.php";
        const DOMAIN_LINE: &str = "ops@example.net downloads.example.test.evil.org";
        // Both lines are cut just after a `.` that the classifier trims.
        const CUT: usize = "ops@example.org http://a.example.com/x.".len();
        assert_eq!(&DOMAIN_LINE[CUT - 1..CUT], ".");
        let mut rdata = vec![0u8; 0x200];
        rdata[..URL_LINE.len()].copy_from_slice(URL_LINE.as_bytes());
        rdata[0x100..0x100 + DOMAIN_LINE.len()].copy_from_slice(DOMAIN_LINE.as_bytes());
        let mut builder = PeBuilder::pe32_plus();
        let text = builder.section(".text", &[0xc3], CODE);
        builder.section(".rdata", &rdata, RDATA);
        builder.entry(text, 0);
        let snapshot = AnalysisSnapshot::from_bytes(builder.build().bytes);

        // Read whole, both lines give their full values.
        let whole = run(&snapshot, &IocBudget::default());
        assert_eq!(whole.coverage.strings_cut, 0);
        find(&whole, IocKind::Url, "http://a.example.com/x.php");
        find(&whole, IocKind::Domain, "downloads.example.test.evil.org");

        // Cut, the truncated URL and domain are dropped, not reported as
        // `http://a.example.com/x` and `downloads.example.test`.
        let cut = run(
            &snapshot,
            &IocBudget {
                max_string_bytes: CUT,
                ..IocBudget::default()
            },
        );
        assert_eq!(cut.coverage.strings_cut, 2);
        assert_eq!(cut.coverage.values_at_cut, 2);
        let mut values: Vec<(IocKind, &str)> = cut
            .iocs
            .iter()
            .map(|ioc| (ioc.kind, ioc.value.as_str()))
            .collect();
        values.sort();
        assert_eq!(
            values,
            [
                (IocKind::Email, "ops@example.net"),
                (IocKind::Email, "ops@example.org"),
            ]
        );
    }

    /// The same cut inside the tail of a Windows path: the path runs into
    /// the cut and is dropped, and so are the URL and domain read from its
    /// last word, not reported as `http://evil.example.com/x` and
    /// `evil.example.test`.
    #[test]
    fn path_tail_values_trimmed_before_a_cut_are_dropped() {
        const URL_LINE: &str = "C:\\Temp\\run now http://evil.example.com/x.php";
        const DOMAIN_LINE: &str = "C:\\Program Files\\app123 evil.example.test.evil.org";
        const CUT: usize = "C:\\Temp\\run now http://evil.example.com/x.".len();
        assert_eq!(&DOMAIN_LINE[CUT - 1..CUT], ".");
        let mut rdata = vec![0u8; 0x200];
        rdata[..URL_LINE.len()].copy_from_slice(URL_LINE.as_bytes());
        rdata[0x100..0x100 + DOMAIN_LINE.len()].copy_from_slice(DOMAIN_LINE.as_bytes());
        let mut builder = PeBuilder::pe32_plus();
        let text = builder.section(".text", &[0xc3], CODE);
        builder.section(".rdata", &rdata, RDATA);
        builder.entry(text, 0);
        let snapshot = AnalysisSnapshot::from_bytes(builder.build().bytes);

        let whole = run(&snapshot, &IocBudget::default());
        assert_eq!(whole.coverage.strings_cut, 0);
        find(&whole, IocKind::FilePath, URL_LINE);
        find(&whole, IocKind::Url, "http://evil.example.com/x.php");
        find(&whole, IocKind::FilePath, DOMAIN_LINE);
        find(&whole, IocKind::Domain, "evil.example.test.evil.org");

        let cut = run(
            &snapshot,
            &IocBudget {
                max_string_bytes: CUT,
                ..IocBudget::default()
            },
        );
        assert_eq!(cut.coverage.strings_cut, 2);
        // Two paths and the two network values in their tails.
        assert_eq!(cut.coverage.values_at_cut, 4);
        let values: Vec<(IocKind, &str)> = cut
            .iocs
            .iter()
            .map(|ioc| (ioc.kind, ioc.value.as_str()))
            .collect();
        assert_eq!(values, []);
    }

    /// Two values that only a cut would create: a domain in a path's last
    /// word, which past the cut holds a `\` and so belongs to the path, and
    /// the dotted scheme of a URL cut inside its `://`. Neither is reported.
    #[test]
    fn values_that_only_a_cut_creates_are_dropped() {
        const PATH_LINE: &str = "C:\\Program Files\\app evil.example.com,v2\\bin\\x.dll";
        const URL_LINE: &str = "please run this now go com.example.app://open/x";
        const CUT: usize = "C:\\Program Files\\app evil.example.com,v2".len();
        assert_eq!(&URL_LINE[CUT - 2..CUT], ":/");
        let mut rdata = vec![0u8; 0x200];
        rdata[..PATH_LINE.len()].copy_from_slice(PATH_LINE.as_bytes());
        rdata[0x100..0x100 + URL_LINE.len()].copy_from_slice(URL_LINE.as_bytes());
        let mut builder = PeBuilder::pe32_plus();
        let text = builder.section(".text", &[0xc3], CODE);
        builder.section(".rdata", &rdata, RDATA);
        builder.entry(text, 0);
        let snapshot = AnalysisSnapshot::from_bytes(builder.build().bytes);

        let whole = run(&snapshot, &IocBudget::default());
        assert_eq!(whole.coverage.strings_cut, 0);
        let mut values: Vec<(IocKind, &str)> = whole
            .iocs
            .iter()
            .map(|ioc| (ioc.kind, ioc.value.as_str()))
            .collect();
        values.sort();
        assert_eq!(
            values,
            [
                (IocKind::Url, "com.example.app://open/x"),
                (IocKind::FilePath, PATH_LINE),
            ]
        );

        let cut = run(
            &snapshot,
            &IocBudget {
                max_string_bytes: CUT,
                ..IocBudget::default()
            },
        );
        assert_eq!(cut.coverage.strings_cut, 2);
        // The cut path, the domain in its last word, and the scheme.
        assert_eq!(cut.coverage.values_at_cut, 3);
        let values: Vec<(IocKind, &str)> = cut
            .iocs
            .iter()
            .map(|ioc| (ioc.kind, ioc.value.as_str()))
            .collect();
        assert_eq!(values, []);
    }

    /// A cut at any byte of a URL's scheme, separator, or authority reports
    /// nothing from the URL: not the partial URL, and not its dotted scheme
    /// as a domain, also when the host check refuses the authority as cut
    /// (`[2001:db8`, `user@`, `admin.example.com:se`). At every cut of the
    /// line, every value reported is a value of the whole line.
    #[test]
    fn cuts_inside_a_url_report_nothing_from_it() {
        const PREFIX: &str = "ops@example.net go ";
        const URLS: &[&str] = &[
            "com.example.app://[2001:db8::1]/x",
            "com.example.app://user@h.example.com/x",
            "com.vendor.app://admin.example.com:secret@host.example.org/a",
            "http://[2001:db8::1]:8080/a?b=1",
        ];
        for url in URLS {
            let line = format!("{PREFIX}{url}");
            let rest = &url[url.find("://").unwrap() + 3..];
            let authority_end = line.len() - rest.len() + rest.find(['/', '?']).unwrap();
            let mut rdata = vec![0u8; 0x100];
            rdata[..line.len()].copy_from_slice(line.as_bytes());
            let mut builder = PeBuilder::pe32_plus();
            let text = builder.section(".text", &[0xc3], CODE);
            builder.section(".rdata", &rdata, RDATA);
            builder.entry(text, 0);
            let snapshot = AnalysisSnapshot::from_bytes(builder.build().bytes);
            let values = |report: &IocReport| -> Vec<(IocKind, String)> {
                let mut values: Vec<_> = report
                    .iocs
                    .iter()
                    .map(|ioc| (ioc.kind, ioc.value.clone()))
                    .collect();
                values.sort();
                values
            };

            let whole = run(&snapshot, &IocBudget::default());
            assert_eq!(whole.coverage.strings_cut, 0, "{line:?}");
            let whole = values(&whole);
            assert_eq!(
                whole,
                [
                    (IocKind::Url, (*url).to_owned()),
                    (IocKind::Email, "ops@example.net".to_owned()),
                ],
                "{line:?}"
            );
            for cut in PREFIX.len() + 1..line.len() {
                let report = run(
                    &snapshot,
                    &IocBudget {
                        max_string_bytes: cut,
                        ..IocBudget::default()
                    },
                );
                assert_eq!(report.coverage.strings_cut, 1, "{line:?} cut at {cut}");
                let found = values(&report);
                for value in &found {
                    assert!(
                        whole.contains(value),
                        "{:?} (cut from {line:?}) reports {value:?}, which the whole line \
                         does not: {whole:?}",
                        &line[..cut]
                    );
                }
                if cut <= authority_end {
                    assert_eq!(
                        found,
                        [(IocKind::Email, "ops@example.net".to_owned())],
                        "{:?} (cut from {line:?})",
                        &line[..cut]
                    );
                }
            }
        }
    }

    #[test]
    fn mismatched_and_hostile_reports_are_skipped() {
        let snapshot = sample();
        let mut triage = snapshot.pe_triage(Cancellation::NEVER).unwrap();
        let reported = triage.strings.len();
        // A report applied to a different file never decodes to its previews.
        let other = AnalysisSnapshot::from_bytes(vec![b'x'; 0x2000]);
        let report = extract(
            &other,
            &IocInputs::new(&triage),
            &IocBudget::default(),
            Cancellation::NEVER,
        )
        .unwrap();
        assert!(report.iocs.is_empty());
        assert_eq!(report.coverage.strings_unreadable, reported);
        assert!(report.warnings.len() <= MAX_WARNINGS + 1);

        // Spans at the end of the address space, odd UTF-16 sizes, and empty spans.
        let template = triage.strings[0].clone();
        for (offset, size, encoding) in [
            (usize::MAX, usize::MAX, Encoding::Ascii),
            (usize::MAX - 1, 4, Encoding::Ascii),
            (0x600, 3, Encoding::Utf16Le),
            (0x600, 0, Encoding::Ascii),
        ] {
            let mut hostile = template.clone();
            hostile.span.file_offset = offset;
            hostile.span.size = size;
            hostile.span.rva = Some(u32::MAX);
            hostile.encoding = encoding;
            triage.strings.push(hostile);
        }
        // A real span with an empty or shortened preview vouches for nothing.
        for keep in [0, 3] {
            let mut short = template.clone();
            short.text.truncate(keep);
            triage.strings.push(short);
        }
        let report = extract(
            &snapshot,
            &IocInputs::new(&triage),
            &IocBudget::default(),
            Cancellation::NEVER,
        )
        .unwrap();
        assert_eq!(report.coverage.strings_unreadable, 6);

        // A recovered-strings report is accepted but not read yet.
        let recovered = crate::strings::Report {
            schema: crate::strings::model::Schema,
            sample_sha256: "0".repeat(64),
            items: Vec::new(),
            coverage: Default::default(),
        };
        let inputs = IocInputs {
            recovered_strings: Some(&recovered),
            ..IocInputs::new(&triage)
        };
        let report = extract(
            &snapshot,
            &inputs,
            &IocBudget::default(),
            Cancellation::NEVER,
        )
        .unwrap();
        assert!(report.warnings[0].contains("T18"));
    }

    #[test]
    fn cancellation_stops_extraction() {
        let snapshot = sample();
        let triage = snapshot.pe_triage(Cancellation::NEVER).unwrap();
        let cancelled = || true;
        assert!(matches!(
            extract(
                &snapshot,
                &IocInputs::new(&triage),
                &IocBudget::default(),
                Cancellation::new(&cancelled),
            ),
            Err(Error::Cancelled(_))
        ));

        // A token that trips while strings are being read stops the loop:
        // the first check is on entry, the next ones are once per string.
        assert!(triage.strings.len() >= 3);
        for trip in 2..=triage.strings.len() + 1 {
            let checks = std::cell::Cell::new(0usize);
            let later = || {
                checks.set(checks.get() + 1);
                checks.get() >= trip
            };
            let result = extract(
                &snapshot,
                &IocInputs::new(&triage),
                &IocBudget::default(),
                Cancellation::new(&later),
            );
            assert!(matches!(result, Err(Error::Cancelled(_))), "trip {trip}");
            assert_eq!(checks.get(), trip, "no work after the token tripped");
        }
    }

    #[test]
    fn budgets_below_one_code_unit_skip_strings() {
        let snapshot = sample();
        let triage = snapshot.pe_triage(Cancellation::NEVER).unwrap();
        let report = run(
            &snapshot,
            &IocBudget {
                max_string_bytes: 0,
                ..IocBudget::default()
            },
        );
        assert!(report.iocs.iter().all(|ioc| ioc.kind == IocKind::PdbPath));
        assert_eq!(report.coverage.strings_skipped, triage.strings.len());
        assert_eq!(report.coverage.strings_unreadable, 0);
        assert!(
            report
                .warnings
                .iter()
                .any(|warning| warning.contains("0 bytes per string"))
        );

        // One byte cannot hold a UTF-16 code unit.
        let utf16 = triage
            .strings
            .iter()
            .filter(|found| found.encoding == Encoding::Utf16Le)
            .count();
        assert!(utf16 > 0);
        let one = run(
            &snapshot,
            &IocBudget {
                max_string_bytes: 1,
                ..IocBudget::default()
            },
        );
        assert_eq!(one.coverage.strings_skipped, utf16);
        assert_eq!(one.coverage.strings_unreadable, 0);
    }

    #[test]
    fn report_round_trips_through_json() {
        let report = run(&sample(), &IocBudget::default());
        let json = serde_json::to_string(&report).unwrap();
        assert!(json.contains("\"kind\":\"registry_key\""));
        assert!(json.contains("\"no_reference_found\""));
        let back: IocReport = serde_json::from_str(&json).unwrap();
        assert_eq!(back.iocs, report.iocs);
        assert_eq!(serde_json::to_string(&back).unwrap(), json);
    }
}
