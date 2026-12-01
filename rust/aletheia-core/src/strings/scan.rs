//! Bounded region scanner for text literals (suite plan T18 §4.3, §4.10).
//!
//! [`scan`] reads a list of [`Region`]s, each independently: a hit never
//! crosses a region boundary, and regions that overlap each other are
//! scanned twice, so callers pass disjoint regions. It does no PE parsing;
//! T18-P2's `image.rs` cuts the file into tagged regions and maps hits to
//! spans and references.
//!
//! Encodings and rules:
//! - ASCII and UTF-8 share one pass over every byte. A run is a maximal
//!   sequence of well-formed code points that are text
//!   ([`encoding::is_text`]: TAB, LF, CR, and printable code points of the
//!   recommended scripts). A run with at least one multi-byte sequence, or a
//!   leading UTF-8 byte order mark, is UTF-8; otherwise it is ASCII.
//! - UTF-16LE/BE and UTF-32LE/BE read code units aligned to their width in
//!   file offsets, with surrogates paired. A maximal sequence of text code
//!   points (a segment) is split wherever the next code point's script cannot
//!   share a run with the run so far ([`Script::systems`]): one script plus
//!   Common and Inherited, with Han joining kana (Japanese) or Hangul
//!   (Korean).
//! - A run needs 4 code points, or 3 when its scripts are Han, kana, or
//!   Hangul only, and at least one non-whitespace code point. A byte order
//!   mark counts only at the start of a run and is not part of its text.
//! - A UTF-16 or UTF-32 run of Han, kana, or Hangul is kept only when its
//!   segment ends at a NUL code unit (or the region end, with
//!   [`Options::end_terminates`]). These dense blocks cover about 60% of all
//!   16-bit values, so without this rule random words form short CJK runs;
//!   the spec's script grouping alone does not prevent that (see the
//!   `random_bytes_give_no_cjk_noise` test).
//! - Overlapping hits of different encodings keep the longest, after two
//!   corrections for misreadings, which are about as long as the text they
//!   misread. Narrow text read as UTF-16 is mostly Han (`"ll"` is U+6C6C),
//!   and UTF-16 text read in the other byte order swaps every unit (`L"Ф"`
//!   read big-endian is U+2404). First, a wide run that lies inside one
//!   narrow run, give or take a byte at each end, yields to it. Second, a
//!   UTF-16 run is a shadow when every code unit is two narrow text bytes, a
//!   code point whose byte-swapped value is text below U+2000, or a narrow
//!   digit or punctuation mark beside a NUL, except that its first unit need
//!   only end, and its last unit only start, with a narrow text byte (narrow
//!   text at an odd offset); a shadow yields to any overlapping candidate
//!   that is not one. Among the rest, more bytes win, then more code points,
//!   more ASCII-range code points, the earlier encoding in [`Encoding`]
//!   order, and the earlier offset. Genuine short CJK UTF-16 runs whose
//!   bytes are almost all printable ASCII lose to the narrow reading; narrow
//!   text is the more common case in programs, so ties favor it.
//!
//! Budgets: [`Limits::max_items`] stops the scan and records where;
//! [`Limits::max_text_units`] truncates stored text; [`Limits::max_cluster`]
//! bounds the overlap candidates held at once. Each exhaustion is counted in
//! [`Coverage::omitted_by_limit`], and memory stays proportional to the hits
//! kept. Every loop advances by at least one byte per step and checks
//! cancellation every 4,096 steps.

use super::encoding::{self, ALL_SYSTEMS, BOM, Script};
use super::model::{
    Coverage, DropRule, Encoding, EncodingBytes, Limit, MAX_ITEMS, MAX_TEXT_UNITS, RegionCoverage,
    RegionTag,
};
use crate::cancellation::{Cancellation, Cancelled};
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::ops::Range;

/// Fewest code points in a run.
pub const MIN_UNITS: u32 = 4;
/// Fewest code points in a Han, kana, or Hangul run.
pub const MIN_CJK_UNITS: u32 = 3;
/// Most overlap candidates held at once.
pub const MAX_CLUSTER: usize = 4_096;
const CHECK_INTERVAL: u32 = 4_096;

/// Bytes to scan and where they sit in the file.
#[derive(Debug, Clone, Copy)]
pub struct Region<'a> {
    pub tag: RegionTag,
    /// File offset of `bytes[0]`; wide encodings align to it.
    pub file_offset: usize,
    pub bytes: &'a [u8],
}

/// Which encodings to scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Encodings {
    pub ascii: bool,
    pub utf8: bool,
    pub utf16_le: bool,
    pub utf16_be: bool,
    pub utf32_le: bool,
    pub utf32_be: bool,
}

impl Encodings {
    pub const ALL: Self = Self {
        ascii: true,
        utf8: true,
        utf16_le: true,
        utf16_be: true,
        utf32_le: true,
        utf32_be: true,
    };
    pub const NONE: Self = Self {
        ascii: false,
        utf8: false,
        utf16_le: false,
        utf16_be: false,
        utf32_le: false,
        utf32_be: false,
    };

    pub const fn contains(self, encoding: Encoding) -> bool {
        match encoding {
            Encoding::Ascii => self.ascii,
            Encoding::Utf8 => self.utf8,
            Encoding::Utf16Le => self.utf16_le,
            Encoding::Utf16Be => self.utf16_be,
            Encoding::Utf32Le => self.utf32_le,
            Encoding::Utf32Be => self.utf32_be,
            Encoding::CodePage(_) => false,
        }
    }
}

impl Default for Encodings {
    fn default() -> Self {
        Self::ALL
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Most hits returned; reaching it stops the scan.
    pub max_items: usize,
    /// Most code points stored per hit.
    pub max_text_units: usize,
    /// Most overlap candidates held before they are resolved.
    pub max_cluster: usize,
}

impl Limits {
    pub const DEFAULT: Self = Self {
        max_items: MAX_ITEMS,
        max_text_units: MAX_TEXT_UNITS,
        max_cluster: MAX_CLUSTER,
    };
}

impl Default for Limits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Options {
    pub encodings: Encodings,
    pub min_units: u32,
    pub min_cjk_units: u32,
    /// Whether the region end stands in for the NUL that a UTF-16 or UTF-32
    /// Han, kana, or Hangul run needs. Off for file regions, whose strings
    /// end with a NUL; a caller scanning an exactly delimited buffer may turn
    /// it on.
    pub end_terminates: bool,
    pub limits: Limits,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            encodings: Encodings::ALL,
            min_units: MIN_UNITS,
            min_cjk_units: MIN_CJK_UNITS,
            end_terminates: false,
            limits: Limits::DEFAULT,
        }
    }
}

/// One string found in one region.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    /// Index of the region in the scanned list.
    pub region: usize,
    pub encoding: Encoding,
    /// File offset of the first byte, a byte order mark included.
    pub file_offset: usize,
    /// Bytes in the hit, a byte order mark included.
    pub size: usize,
    /// At most [`Limits::max_text_units`] code points, without the BOM.
    pub text: String,
    /// Code points in the whole hit, saturating at `u32::MAX`.
    pub units: u32,
    pub truncated: bool,
    /// The hit starts with a byte order mark.
    pub bom: bool,
    /// A NUL code unit, or the region end, follows the hit.
    pub terminated: bool,
}

impl Hit {
    pub fn file_range(&self) -> Range<usize> {
        self.file_offset..self.file_offset.saturating_add(self.size)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Scan {
    /// Sorted by (file offset, encoding, region).
    pub hits: Vec<Hit>,
    pub coverage: Coverage,
}

/// Scans `regions` in order under `options`.
pub fn scan(
    regions: &[Region<'_>],
    options: &Options,
    cancel: Cancellation<'_>,
) -> Result<Scan, Cancelled> {
    cancel.check()?;
    let mut output = Scan::default();
    let mut ticker = Ticker::default();
    let mut stopped = false;
    for (index, region) in regions.iter().enumerate() {
        let mut coverage = RegionCoverage {
            tag: region.tag,
            file_offset: region.file_offset,
            size: region.bytes.len(),
            scanned: Vec::new(),
            stopped_at: None,
            skipped: false,
        };
        if stopped || region.file_offset.checked_add(region.bytes.len()).is_none() {
            coverage.skipped = true;
            output.coverage.regions.push(coverage);
            continue;
        }
        let mut state = RegionScan {
            index,
            region,
            options,
            scanners: scanners(region, options.encodings),
            cluster: Vec::new(),
            cluster_end: 0,
            accepted_end: 0,
            stopped_at: None,
        };
        state.run(&mut output, &mut ticker, cancel)?;
        for scanner in &state.scanners {
            let bytes = scanner.cursor().min(region.bytes.len()) as u64;
            for &encoding in scanner.encodings() {
                if options.encodings.contains(encoding) {
                    coverage.scanned.push(EncodingBytes { encoding, bytes });
                }
            }
        }
        coverage.scanned.sort_by_key(|entry| entry.encoding);
        coverage.stopped_at = state.stopped_at;
        stopped = state.stopped_at.is_some();
        output.coverage.regions.push(coverage);
    }
    output.hits.sort_by(|a, b| {
        (a.file_offset, a.encoding, a.region).cmp(&(b.file_offset, b.encoding, b.region))
    });
    output.coverage.kept = output.hits.len() as u64;
    Ok(output)
}

#[derive(Default)]
struct Ticker(u32);

impl Ticker {
    fn tick(&mut self, cancel: Cancellation<'_>) -> Result<(), Cancelled> {
        self.0 += 1;
        if self.0 >= CHECK_INTERVAL {
            self.0 = 0;
            cancel.check()
        } else {
            Ok(())
        }
    }
}

/// A run that passed the per-encoding rules, before overlap resolution.
/// Offsets are region-relative.
#[derive(Debug, Clone, Copy)]
struct Candidate {
    encoding: Encoding,
    start: usize,
    end: usize,
    units: u64,
    ascii: u64,
    shadow: bool,
    bom: bool,
    terminated: bool,
}

impl Candidate {
    fn size(&self) -> usize {
        self.end - self.start
    }

    /// Candidates of one class never overlap each other: ASCII and UTF-8
    /// share one pass, and each wide encoding has its own.
    fn class(&self) -> usize {
        match self.encoding {
            Encoding::Ascii | Encoding::Utf8 | Encoding::CodePage(_) => 0,
            Encoding::Utf16Le => 1,
            Encoding::Utf16Be => 2,
            Encoding::Utf32Le => 3,
            Encoding::Utf32Be => 4,
        }
    }

    /// Overlap precedence: `Less` wins.
    fn precedence(&self, other: &Self) -> Ordering {
        self.shadow
            .cmp(&other.shadow)
            .then_with(|| other.size().cmp(&self.size()))
            .then_with(|| other.units.cmp(&self.units))
            .then_with(|| other.ascii.cmp(&self.ascii))
            .then_with(|| self.encoding.cmp(&other.encoding))
            .then_with(|| self.start.cmp(&other.start))
    }
}

#[derive(Default)]
struct RunStats {
    units: u64,
    ascii: u64,
    cjk: bool,
    other_script: bool,
    visible: bool,
    multibyte: bool,
}

impl RunStats {
    fn add(&mut self, c: char, script: Script) {
        self.units += 1;
        if u32::from(c) < 0x80 {
            self.ascii += 1;
        }
        if !c.is_whitespace() {
            self.visible = true;
        }
        if script.is_cjk() {
            self.cjk = true;
        } else if !script.is_neutral() {
            self.other_script = true;
        }
    }

    fn cjk_only(&self) -> bool {
        self.cjk && !self.other_script
    }

    /// The rule that drops this run, if any.
    fn rejection(&self, options: &Options) -> Option<DropRule> {
        let minimum = if self.cjk_only() {
            options.min_cjk_units
        } else {
            options.min_units
        };
        if self.units < u64::from(minimum.max(1)) {
            Some(DropRule::TooShort)
        } else if !self.visible {
            Some(DropRule::WhitespaceOnly)
        } else {
            None
        }
    }
}

fn is_text_byte(byte: u8) -> bool {
    matches!(byte, 0x09 | 0x0a | 0x0d | 0x20..=0x7e)
}

/// Whether a UTF-16 run so far looks like narrow or opposite-endian text
/// read as UTF-16 (see the module documentation).
#[derive(Default)]
struct Shadow {
    units: u64,
    /// The first unit fits the pattern or ends with a narrow text byte.
    first: bool,
    /// Every unit after the first and before the latest fits the pattern.
    inner: bool,
    /// The latest unit (after the first): (fits, fits or starts with a
    /// narrow text byte).
    latest: Option<(bool, bool)>,
}

impl Shadow {
    /// Adds one code point read from `unit` (its bytes in file order).
    fn add(&mut self, unit: &[u8], value: u32) {
        let (fits, opens, closes) = match *unit {
            [first, second] => {
                let pair = is_text_byte(first) && is_text_byte(second);
                let swapped = char::from_u32(((value & 0xff) << 8) | (value >> 8))
                    .is_some_and(|c| u32::from(c) < 0x2000 && encoding::is_text(c));
                // A narrow digit or punctuation mark beside a NUL: the end of
                // one narrow string inside a misread run. (A letter would
                // have split the run by script.)
                let narrow_end = value < 0x80 && !char::from(value as u8).is_ascii_alphabetic();
                let fits = pair || swapped || narrow_end;
                (
                    fits,
                    fits || is_text_byte(second),
                    fits || is_text_byte(first),
                )
            }
            // A surrogate pair is never a misreading of narrow text.
            _ => (false, false, false),
        };
        if self.units == 0 {
            self.first = opens;
            self.inner = true;
        } else {
            if let Some((previous, _)) = self.latest {
                self.inner &= previous;
            }
            self.latest = Some((fits, closes));
        }
        self.units += 1;
    }

    fn is_shadow(&self) -> bool {
        self.first && self.inner && self.latest.is_some_and(|(_, closes)| closes)
    }
}

enum Scanner {
    Narrow(Narrow),
    Wide(Wide),
}

fn scanners(region: &Region<'_>, encodings: Encodings) -> Vec<Scanner> {
    let mut list = Vec::new();
    if encodings.ascii || encodings.utf8 {
        list.push(Scanner::Narrow(Narrow {
            cursor: 0,
            ascii: encodings.ascii,
            utf8: encodings.utf8,
        }));
    }
    for (encoding, width, big_endian) in [
        (Encoding::Utf16Le, 2, false),
        (Encoding::Utf16Be, 2, true),
        (Encoding::Utf32Le, 4, false),
        (Encoding::Utf32Be, 4, true),
    ] {
        if encodings.contains(encoding) {
            list.push(Scanner::Wide(Wide {
                encoding,
                width,
                big_endian,
                cursor: (width - region.file_offset % width) % width,
                segment: None,
            }));
        }
    }
    list
}

impl Scanner {
    fn next(
        &mut self,
        bytes: &[u8],
        options: &Options,
        coverage: &mut Coverage,
        ticker: &mut Ticker,
        cancel: Cancellation<'_>,
    ) -> Result<Option<Candidate>, Cancelled> {
        match self {
            Self::Narrow(narrow) => narrow.next(bytes, options, coverage, ticker, cancel),
            Self::Wide(wide) => wide.next(bytes, options, coverage, ticker, cancel),
        }
    }

    fn cursor(&self) -> usize {
        match self {
            Self::Narrow(narrow) => narrow.cursor,
            Self::Wide(wide) => wide.cursor,
        }
    }

    fn encodings(&self) -> &'static [Encoding] {
        match self {
            Self::Narrow(_) => &[Encoding::Ascii, Encoding::Utf8],
            Self::Wide(wide) => match wide.encoding {
                Encoding::Utf16Le => &[Encoding::Utf16Le],
                Encoding::Utf16Be => &[Encoding::Utf16Be],
                Encoding::Utf32Le => &[Encoding::Utf32Le],
                _ => &[Encoding::Utf32Be],
            },
        }
    }
}

/// The shared ASCII and UTF-8 pass.
struct Narrow {
    cursor: usize,
    ascii: bool,
    utf8: bool,
}

const UTF8_BOM: [u8; 3] = [0xef, 0xbb, 0xbf];

impl Narrow {
    fn next(
        &mut self,
        bytes: &[u8],
        options: &Options,
        coverage: &mut Coverage,
        ticker: &mut Ticker,
        cancel: Cancellation<'_>,
    ) -> Result<Option<Candidate>, Cancelled> {
        while self.cursor < bytes.len() {
            ticker.tick(cancel)?;
            let start = self.cursor;
            let mut at = start;
            let bom = self.utf8 && bytes[start..].starts_with(&UTF8_BOM);
            if bom {
                at += UTF8_BOM.len();
            }
            let mut stats = RunStats::default();
            while let Some(&byte) = bytes.get(at) {
                let (c, length) = if byte < 0x80 {
                    (char::from(byte), 1)
                } else if self.utf8 {
                    match encoding::decode_utf8(bytes, at) {
                        Ok(decoded) => decoded,
                        Err(_) => break,
                    }
                } else {
                    break;
                };
                if c == BOM {
                    break;
                }
                let Some(script) = encoding::script(c) else {
                    break;
                };
                stats.add(c, script);
                stats.multibyte |= length > 1;
                at += length;
                ticker.tick(cancel)?;
            }
            if stats.units == 0 {
                self.cursor = if bom { at } else { start + 1 };
                if bom {
                    coverage.count_drop(DropRule::TooShort, 1);
                }
                continue;
            }
            self.cursor = at;
            let encoding = if stats.multibyte || bom {
                Encoding::Utf8
            } else {
                Encoding::Ascii
            };
            if encoding == Encoding::Ascii && !self.ascii {
                continue;
            }
            if let Some(rule) = stats.rejection(options) {
                coverage.count_drop(rule, 1);
                continue;
            }
            return Ok(Some(Candidate {
                encoding,
                start,
                end: at,
                units: stats.units,
                ascii: stats.ascii,
                shadow: false,
                bom,
                terminated: bytes.get(at).is_none_or(|&byte| byte == 0),
            }));
        }
        Ok(None)
    }
}

/// A maximal sequence of text code points in one wide encoding.
#[derive(Debug, Clone, Copy)]
struct Segment {
    start: usize,
    end: usize,
    /// A NUL code unit follows it.
    nul: bool,
    /// Fewer bytes than one code unit follow it in the region.
    at_end: bool,
}

/// One UTF-16 or UTF-32 pass.
struct Wide {
    encoding: Encoding,
    width: usize,
    big_endian: bool,
    cursor: usize,
    segment: Option<Segment>,
}

impl Wide {
    fn decode(&self, bytes: &[u8], at: usize) -> Option<(char, usize)> {
        let decoded = if self.width == 2 {
            encoding::decode_utf16(bytes, at, self.big_endian)
        } else {
            encoding::decode_utf32(bytes, at, self.big_endian)
        };
        decoded.ok()
    }

    fn next(
        &mut self,
        bytes: &[u8],
        options: &Options,
        coverage: &mut Coverage,
        ticker: &mut Ticker,
        cancel: Cancellation<'_>,
    ) -> Result<Option<Candidate>, Cancelled> {
        loop {
            ticker.tick(cancel)?;
            let Some(segment) = self.segment else {
                if bytes.len().saturating_sub(self.cursor) < self.width {
                    self.cursor = self.cursor.max(bytes.len());
                    return Ok(None);
                }
                self.segment = self.find_segment(bytes, ticker, cancel)?;
                continue;
            };
            if self.cursor >= segment.end {
                self.segment = None;
                continue;
            }
            let start = self.cursor;
            let mut at = start;
            let mut bom = false;
            let mut stats = RunStats::default();
            let mut shadow = Shadow::default();
            let mut systems = ALL_SYSTEMS;
            while at < segment.end {
                ticker.tick(cancel)?;
                let Some((c, length)) = self.decode(bytes, at) else {
                    break;
                };
                if c == BOM && at == segment.start {
                    bom = true;
                    at += length;
                    continue;
                }
                let Some(script) = encoding::script(c) else {
                    break;
                };
                let joined = systems & script.systems();
                if joined == 0 {
                    break;
                }
                systems = joined;
                stats.add(c, script);
                if self.width == 2 {
                    shadow.add(&bytes[at..at + length], u32::from(c));
                }
                at += length;
            }
            if at == start {
                // Unreachable for a validated segment; never loop on it.
                self.cursor = segment.end;
                continue;
            }
            self.cursor = at;
            if let Some(rule) = stats.rejection(options) {
                coverage.count_drop(rule, 1);
                continue;
            }
            if stats.cjk_only() && !(segment.nul || (segment.at_end && options.end_terminates)) {
                coverage.count_drop(DropRule::Unterminated, 1);
                continue;
            }
            return Ok(Some(Candidate {
                encoding: self.encoding,
                start,
                end: at,
                units: stats.units,
                ascii: stats.ascii,
                shadow: self.width == 2 && shadow.is_shadow(),
                bom,
                terminated: at == segment.end && (segment.nul || segment.at_end),
            }));
        }
    }

    /// Advances to the next segment, or past the region when there is none.
    fn find_segment(
        &mut self,
        bytes: &[u8],
        ticker: &mut Ticker,
        cancel: Cancellation<'_>,
    ) -> Result<Option<Segment>, Cancelled> {
        while bytes.len().saturating_sub(self.cursor) >= self.width {
            ticker.tick(cancel)?;
            let start = self.cursor;
            match self.decode(bytes, start) {
                Some((c, length)) if encoding::is_text(c) => {
                    let mut end = start + length;
                    loop {
                        ticker.tick(cancel)?;
                        match self.decode(bytes, end) {
                            Some((c, length)) if c != BOM && encoding::is_text(c) => end += length,
                            _ => break,
                        }
                    }
                    let next = bytes.get(end..end + self.width);
                    return Ok(Some(Segment {
                        start,
                        end,
                        nul: next.is_some_and(|unit| unit.iter().all(|&byte| byte == 0)),
                        at_end: next.is_none(),
                    }));
                }
                _ => self.cursor = start + self.width,
            }
        }
        self.cursor = self.cursor.max(bytes.len());
        Ok(None)
    }
}

/// Marks the wide candidates of a cluster that misread other candidates'
/// bytes: those inside one narrow candidate (give or take a byte at each
/// end), and shadows that overlap a candidate that is not a shadow. The
/// cluster is in (start, encoding) order, so each class's candidates are
/// sorted and disjoint, and every check is a binary search.
fn misreadings(cluster: &[Candidate]) -> Vec<bool> {
    let mut plain: [Vec<usize>; 5] = Default::default();
    for (index, candidate) in cluster.iter().enumerate() {
        if !candidate.shadow {
            plain[candidate.class()].push(index);
        }
    }
    // The last candidate of `list` that starts before `bound`.
    let last_before = |list: &[usize], bound: usize| {
        let count = list.partition_point(|&index| cluster[index].start < bound);
        count
            .checked_sub(1)
            .map(|position| &cluster[list[position]])
    };
    cluster
        .iter()
        .map(|candidate| {
            let class = candidate.class();
            if class == 0 {
                return false;
            }
            let inside_narrow = last_before(&plain[0], candidate.start + 2).is_some_and(|narrow| {
                narrow.end + 1 >= candidate.end && narrow.end > candidate.start
            });
            let shadowed = candidate.shadow
                && plain.iter().enumerate().any(|(other, list)| {
                    other != class
                        && last_before(list, candidate.end)
                            .is_some_and(|plain| plain.end > candidate.start)
                });
            inside_narrow || shadowed
        })
        .collect()
}

/// Per-region state of the merged scan.
struct RegionScan<'r, 'a> {
    index: usize,
    region: &'r Region<'a>,
    options: &'r Options,
    scanners: Vec<Scanner>,
    cluster: Vec<Candidate>,
    cluster_end: usize,
    /// Greatest end of a hit kept in this region.
    accepted_end: usize,
    stopped_at: Option<usize>,
}

impl RegionScan<'_, '_> {
    fn run(
        &mut self,
        output: &mut Scan,
        ticker: &mut Ticker,
        cancel: Cancellation<'_>,
    ) -> Result<(), Cancelled> {
        let bytes = self.region.bytes;
        let mut heads = Vec::with_capacity(self.scanners.len());
        for scanner in &mut self.scanners {
            heads.push(scanner.next(bytes, self.options, &mut output.coverage, ticker, cancel)?);
        }
        let max_cluster = self.options.limits.max_cluster.max(1);
        loop {
            let mut best: Option<(usize, (usize, Encoding))> = None;
            for (index, head) in heads.iter().enumerate() {
                if let Some(candidate) = head {
                    let key = (candidate.start, candidate.encoding);
                    if best.is_none_or(|(_, best_key)| key < best_key) {
                        best = Some((index, key));
                    }
                }
            }
            let Some((index, _)) = best else {
                break;
            };
            let Some(candidate) = heads[index].take() else {
                break;
            };
            heads[index] = self.scanners[index].next(
                bytes,
                self.options,
                &mut output.coverage,
                ticker,
                cancel,
            )?;
            if !self.cluster.is_empty() && candidate.start >= self.cluster_end {
                if !self.resolve(output) {
                    return Ok(());
                }
            } else if self.cluster.len() >= max_cluster {
                output.coverage.count_limit(Limit::Cluster, 1);
                if !self.resolve(output) {
                    return Ok(());
                }
            }
            self.cluster_end = if self.cluster.is_empty() {
                candidate.end
            } else {
                self.cluster_end.max(candidate.end)
            };
            self.cluster.push(candidate);
        }
        self.resolve(output);
        Ok(())
    }

    /// Keeps the non-overlapping winners of the current cluster. Returns
    /// `false` when the item limit stopped the scan.
    fn resolve(&mut self, output: &mut Scan) -> bool {
        let cluster = std::mem::take(&mut self.cluster);
        let misread = misreadings(&cluster);
        let mut order: Vec<&Candidate> = cluster
            .iter()
            .zip(&misread)
            .filter(|&(_, &misread)| !misread)
            .map(|(candidate, _)| candidate)
            .collect();
        output
            .coverage
            .count_drop(DropRule::Overlap, (cluster.len() - order.len()) as u64);
        order.sort_by(|a, b| a.precedence(b));
        let mut kept: BTreeMap<usize, Candidate> = BTreeMap::new();
        for &candidate in order {
            let overlaps = candidate.start < self.accepted_end
                || kept
                    .range(..candidate.end)
                    .next_back()
                    .is_some_and(|(_, other)| other.end > candidate.start);
            if overlaps {
                output.coverage.count_drop(DropRule::Overlap, 1);
            } else {
                kept.insert(candidate.start, candidate);
            }
        }
        for candidate in kept.into_values() {
            let file_offset = self.region.file_offset + candidate.start;
            if output.hits.len() >= self.options.limits.max_items {
                output.coverage.count_limit(Limit::Items, 1);
                self.stopped_at = Some(file_offset);
                return false;
            }
            self.accepted_end = self.accepted_end.max(candidate.end);
            let hit = self.materialize(&candidate, file_offset);
            if hit.truncated {
                output.coverage.count_limit(Limit::TextUnits, 1);
            }
            output.hits.push(hit);
        }
        true
    }

    fn materialize(&self, candidate: &Candidate, file_offset: usize) -> Hit {
        let bytes = &self.region.bytes[candidate.start..candidate.end];
        let max_units = self.options.limits.max_text_units;
        let mut at = if candidate.bom {
            encoding::bom_bytes(candidate.encoding).map_or(0, <[u8]>::len)
        } else {
            0
        };
        let mut text = String::new();
        let mut stored = 0usize;
        while stored < max_units {
            let Ok((c, length)) = encoding::decode_at(candidate.encoding, bytes, at) else {
                break;
            };
            text.push(c);
            stored += 1;
            at += length;
        }
        Hit {
            region: self.index,
            encoding: candidate.encoding,
            file_offset,
            size: candidate.size(),
            text,
            units: u32::try_from(candidate.units).unwrap_or(u32::MAX),
            truncated: candidate.units > max_units as u64,
            bom: candidate.bom,
            terminated: candidate.terminated,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::strings::encoding::decode_exact;

    fn buffer(bytes: &[u8]) -> Region<'_> {
        Region {
            tag: RegionTag::Buffer,
            file_offset: 0,
            bytes,
        }
    }

    fn scan_one(bytes: &[u8]) -> Scan {
        scan(&[buffer(bytes)], &Options::default(), Cancellation::NEVER).unwrap()
    }

    fn found(bytes: &[u8]) -> Vec<(Encoding, usize, usize, String)> {
        scan_one(bytes)
            .hits
            .into_iter()
            .map(|hit| (hit.encoding, hit.file_offset, hit.size, hit.text))
            .collect()
    }

    fn utf16(text: &str, big_endian: bool) -> Vec<u8> {
        text.encode_utf16()
            .flat_map(|unit| {
                if big_endian {
                    unit.to_be_bytes()
                } else {
                    unit.to_le_bytes()
                }
            })
            .collect()
    }

    fn utf32(text: &str, big_endian: bool) -> Vec<u8> {
        text.chars()
            .flat_map(|c| {
                let value = u32::from(c);
                if big_endian {
                    value.to_be_bytes()
                } else {
                    value.to_le_bytes()
                }
            })
            .collect()
    }

    /// `pieces` joined, each at its offset (zero-filled between them).
    fn layout(size: usize, pieces: &[(usize, &[u8])]) -> Vec<u8> {
        let mut bytes = vec![0u8; size];
        for &(offset, piece) in pieces {
            bytes[offset..offset + piece.len()].copy_from_slice(piece);
        }
        bytes
    }

    fn s(text: &str) -> String {
        text.into()
    }

    const NARROW: Encodings = Encodings {
        ascii: true,
        utf8: true,
        ..Encodings::NONE
    };
    const UTF16_LE: Encodings = Encodings {
        utf16_le: true,
        ..Encodings::NONE
    };

    fn found_with(bytes: &[u8], encodings: Encodings) -> Vec<(Encoding, usize, usize, String)> {
        let options = Options {
            encodings,
            ..Options::default()
        };
        scan_one_with(bytes, &options)
            .hits
            .into_iter()
            .map(|hit| (hit.encoding, hit.file_offset, hit.size, hit.text))
            .collect()
    }

    #[test]
    fn ascii_and_utf8_follow_the_narrow_rules() {
        use Encoding::{Ascii, Utf8};
        let found = |bytes: &[u8]| found_with(bytes, NARROW);
        assert_eq!(found(b"\x01hello\x00"), vec![(Ascii, 1, 5, s("hello"))]);
        assert_eq!(
            found(b"tab\there\r\n\x00"),
            vec![(Ascii, 0, 10, s("tab\there\r\n"))]
        );
        assert_eq!(found(b"\x00abc\x00"), vec![]);
        assert_eq!(found(b"\x00 \t \r\n \x00"), vec![]);
        let accented = "h\u{e9}llo w\u{f6}rld";
        assert_eq!(
            found(&layout(24, &[(2, accented.as_bytes())])),
            vec![(Utf8, 2, 13, s(accented))]
        );
        // Overlong '/' (C0 AF) is not text: it splits the run.
        assert_eq!(
            found(b"\x00abcd\xc0\xafwxyz\x00"),
            vec![(Ascii, 1, 4, s("abcd")), (Ascii, 7, 4, s("wxyz"))]
        );
        // An encoded surrogate (ED A0 80) and a lone continuation split runs.
        assert_eq!(
            found(b"abcd\xed\xa0\x80efgh\x80ijkl"),
            vec![
                (Ascii, 0, 4, s("abcd")),
                (Ascii, 7, 4, s("efgh")),
                (Ascii, 12, 4, s("ijkl"))
            ]
        );
        // A leading BOM makes the run UTF-8 and is not part of the text.
        let narrow = Options {
            encodings: NARROW,
            ..Options::default()
        };
        let result = scan_one_with(b"\x00\xef\xbb\xbfhello\x00", &narrow);
        assert_eq!(result.hits.len(), 1);
        let hit = &result.hits[0];
        assert_eq!((hit.encoding, hit.file_offset, hit.size), (Utf8, 1, 8));
        assert_eq!(hit.text, "hello");
        assert!(hit.bom && hit.terminated && hit.units == 5);
        // A BOM inside a run ends it and starts the next one.
        assert_eq!(
            found(b"abcd\xef\xbb\xbfwxyz"),
            vec![(Ascii, 0, 4, s("abcd")), (Utf8, 4, 7, s("wxyz"))]
        );
        // CJK runs need 3 code points; mixed runs need 4.
        assert_eq!(
            found("\0中文字\0".as_bytes()),
            vec![(Utf8, 1, 9, s("中文字"))]
        );
        assert_eq!(found("\0中文\0".as_bytes()), vec![]);
        assert_eq!(found("\0a中b\0".as_bytes()), vec![]);
        // Narrow runs do not split by script.
        assert_eq!(
            found("Файл not found".as_bytes()),
            vec![(Utf8, 0, 18, s("Файл not found"))]
        );
    }

    #[test]
    fn utf16_follows_the_wide_rules() {
        use Encoding::{Utf16Be, Utf16Le};
        let hello_le = utf16("Hello", false);
        assert_eq!(
            found(&layout(16, &[(2, &hello_le)])),
            vec![(Utf16Le, 2, 10, s("Hello"))]
        );
        let hello_be = utf16("Hello", true);
        assert_eq!(
            found(&layout(16, &[(2, &hello_be)])),
            vec![(Utf16Be, 2, 10, s("Hello"))]
        );
        // A BOM is kept in the span, not the text; the reversed reading
        // starts with U+FFFE, a noncharacter.
        let mut with_bom = vec![0xff, 0xfe];
        with_bom.extend(utf16("Привет", false));
        let result = scan_one(&layout(20, &[(2, &with_bom)]));
        assert_eq!(result.hits.len(), 1);
        assert_eq!(result.hits[0].encoding, Utf16Le);
        assert_eq!((result.hits[0].file_offset, result.hits[0].size), (2, 14));
        assert_eq!(result.hits[0].text, "Привет");
        assert!(result.hits[0].bom);
        // A surrogate pair is one code point.
        let emoji = utf16("A\u{1f600}BC", false);
        assert_eq!(
            found(&layout(16, &[(0, &emoji)])),
            vec![(Utf16Le, 0, 10, s("A\u{1f600}BC"))]
        );
        // A lone high surrogate splits the run.
        let mut lone = utf16("abcd", false);
        lone.extend([0x00, 0xd8]);
        lone.extend(utf16("efgh", false));
        assert_eq!(
            found(&layout(24, &[(0, &lone)])),
            vec![(Utf16Le, 0, 8, s("abcd")), (Utf16Le, 10, 8, s("efgh"))]
        );
        // UTF-16BE at an odd offset is not UTF-16BE: units align to file
        // offsets, so the bytes read as UTF-16LE from the next even offset.
        let misaligned = layout(24, &[(3, &utf16("Привет", true))]);
        let hits = scan_one(&misaligned).hits;
        assert!(hits.iter().all(|hit| hit.encoding != Utf16Be), "{hits:?}");
        assert!(hits.iter().all(|hit| hit.file_offset.is_multiple_of(2)));
        // A region at an odd file offset aligns to the file, not the region.
        let region = Region {
            tag: RegionTag::Buffer,
            file_offset: 1,
            bytes: &layout(16, &[(1, &hello_le)]),
        };
        let hits = scan(&[region], &Options::default(), Cancellation::NEVER)
            .unwrap()
            .hits;
        assert_eq!(hits.len(), 1);
        assert_eq!((hits[0].encoding, hits[0].file_offset), (Utf16Le, 2));
    }

    #[test]
    fn wide_runs_group_scripts_and_gate_cjk() {
        use Encoding::Utf16Le;
        // One script plus Common per run.
        let mixed = utf16("Файл not found", false);
        assert_eq!(
            found(&layout(40, &[(0, &mixed)])),
            vec![
                (Utf16Le, 0, 10, s("Файл ")),
                (Utf16Le, 10, 18, s("not found"))
            ]
        );
        // Japanese mixes Han, Hiragana, and Katakana.
        let japanese = utf16("ファイルが見つかりません", false);
        assert_eq!(
            found(&layout(32, &[(0, &japanese)])),
            vec![(Utf16Le, 0, 24, s("ファイルが見つかりません"))]
        );
        // Han joins Hangul as Korean; Hangul and kana do not share a run, and
        // each part needs only 3 code points.
        let korean = utf16("中文字한국어", false);
        assert_eq!(
            found(&layout(16, &[(0, &korean)])),
            vec![(Utf16Le, 0, 12, s("中文字한국어"))]
        );
        let apart = utf16("한국어ファイル", false);
        assert_eq!(
            found_with(&layout(20, &[(0, &apart)]), UTF16_LE),
            vec![(Utf16Le, 0, 6, s("한국어")), (Utf16Le, 6, 8, s("ファイル"))]
        );
        let le_only = Options {
            encodings: UTF16_LE,
            ..Options::default()
        };
        let two = utf16("中文", false);
        let result = scan_one_with(&layout(8, &[(0, &two)]), &le_only);
        assert!(result.hits.is_empty());
        assert!(result.coverage.dropped(DropRule::TooShort) > 0);
        // A CJK run whose segment does not end at a NUL is dropped; a Latin
        // run in the same position is kept.
        let private_use = 0xe000u16.to_le_bytes();
        let mut cjk = utf16("中文字符串", false);
        cjk.extend(private_use);
        let result = scan_one_with(&layout(16, &[(2, &cjk)]), &le_only);
        assert!(result.hits.is_empty(), "{:?}", result.hits);
        assert_eq!(result.coverage.dropped(DropRule::Unterminated), 1);
        let mut latin = utf16("Hello", false);
        latin.extend(private_use);
        let result = scan_one_with(&layout(16, &[(2, &latin)]), &le_only);
        assert_eq!(result.hits.len(), 1);
        assert!(!result.hits[0].terminated);
        // Every split run of a terminated segment counts as terminated.
        let split = utf16("文件 file.txt 未找到", false);
        let texts: Vec<String> = scan_one_with(&layout(40, &[(0, &split)]), &le_only)
            .hits
            .into_iter()
            .map(|hit| hit.text)
            .collect();
        assert_eq!(texts, vec![s("文件 "), s("file.txt "), s("未找到")]);
    }

    #[test]
    fn utf32_follows_the_wide_rules() {
        use Encoding::{Utf32Be, Utf32Le};
        for (big_endian, encoding) in [(false, Utf32Le), (true, Utf32Be)] {
            let text = "\u{416}\u{443}\u{43a} \u{436}\u{438}\u{43b}\u{1f600}";
            let bytes = layout(48, &[(4, &utf32(text, big_endian))]);
            assert_eq!(found(&bytes), vec![(encoding, 4, 32, s(text))]);
            // At offset 2 mod 4 nothing reads as the same UTF-32 form.
            let misaligned = layout(48, &[(6, &utf32(text, big_endian))]);
            assert!(
                scan_one(&misaligned)
                    .hits
                    .iter()
                    .all(|hit| hit.encoding != encoding)
            );
        }
        // A surrogate value or one past U+10FFFF splits the run.
        let mut bytes = utf32("abcd", false);
        bytes.extend(0xd800u32.to_le_bytes());
        bytes.extend(utf32("efgh", false));
        bytes.extend(0x11_0000u32.to_le_bytes());
        bytes.extend(utf32("ijkl", false));
        let hits: Vec<(usize, String)> = scan_one(&layout(64, &[(0, &bytes)]))
            .hits
            .into_iter()
            .filter(|hit| hit.encoding == Utf32Le)
            .map(|hit| (hit.file_offset, hit.text))
            .collect();
        assert_eq!(hits, vec![(0, s("abcd")), (20, s("efgh")), (40, s("ijkl"))]);
    }

    #[test]
    fn overlaps_keep_the_most_plausible_hit() {
        use Encoding::{Ascii, Utf16Be, Utf16Le};
        // ASCII text read as UTF-16 is Han; the shadow yields at any offset.
        for offset in [0, 1, 2, 3] {
            let bytes = layout(32, &[(offset, b"Hello, World and more!")]);
            assert_eq!(
                found(&bytes),
                vec![(Ascii, offset, 22, s("Hello, World and more!"))],
                "offset {offset}"
            );
        }
        // A table of short names separated by NULs keeps every name.
        let table = b"abcd\0efgh\0ijkl\0mnopqr\0stuvwxy\0";
        let names: Vec<String> = scan_one(table)
            .hits
            .into_iter()
            .map(|hit| hit.text)
            .collect();
        assert_eq!(
            names,
            vec![s("abcd"), s("efgh"), s("ijkl"), s("mnopqr"), s("stuvwxy")]
        );
        // UTF-16LE Chinese keeps its text over the ASCII it contains.
        let chinese = utf16("文件未找到", false);
        assert!(
            chinese
                .windows(4)
                .any(|window| window.iter().all(|b| (0x20..0x7f).contains(b)))
        );
        assert_eq!(
            found(&layout(16, &[(0, &chinese)])),
            vec![(Utf16Le, 0, 10, s("文件未找到"))]
        );
        // Latin text in one byte order shadows the other.
        let hello_be = utf16("Hello world", true);
        assert_eq!(
            found(&layout(30, &[(4, &hello_be)])),
            vec![(Utf16Be, 4, 22, s("Hello world"))]
        );
        let result = scan_one(&layout(30, &[(4, &utf16("Hello world", false))]));
        assert_eq!(result.hits.len(), 1);
        assert_eq!(result.hits[0].encoding, Utf16Le);
        assert!(result.coverage.dropped(DropRule::Overlap) >= 1);
        // A short narrow string whose UTF-16 reading starts one byte early.
        assert_eq!(found(b"\x01hello\x00"), vec![(Ascii, 1, 5, s("hello"))]);
        // Cyrillic UTF-16LE read big-endian is Han and symbols; it yields.
        let cyrillic = utf16("Привет мир", false);
        assert_eq!(
            found(&layout(40, &[(2, &cyrillic)])),
            vec![(Utf16Le, 2, 20, s("Привет мир"))]
        );
        // UTF-8 Cyrillic read as UTF-16 is Han and Hangul (Korean) inside the
        // UTF-8 run; it yields.
        let utf8 = "Привет, мир!";
        for offset in [0, 1] {
            assert_eq!(
                found(&layout(40, &[(offset, utf8.as_bytes())])),
                vec![(Encoding::Utf8, offset, utf8.len(), s(utf8))],
                "offset {offset}"
            );
        }
        // Japanese UTF-16LE over the ASCII its bytes contain.
        let japanese = utf16("ファイルが見つかりません", false);
        assert_eq!(
            found(&layout(32, &[(0, &japanese)])),
            vec![(Utf16Le, 0, 24, s("ファイルが見つかりません"))]
        );
    }

    #[test]
    fn the_region_end_can_stand_in_for_a_nul() {
        let cjk = utf16("中文字符串", false);
        let mut options = Options {
            encodings: UTF16_LE,
            ..Options::default()
        };
        let result = scan_one_with(&cjk, &options);
        assert!(result.hits.is_empty());
        assert_eq!(result.coverage.dropped(DropRule::Unterminated), 1);
        options.end_terminates = true;
        let result = scan_one_with(&cjk, &options);
        assert_eq!(result.hits.len(), 1);
        assert_eq!(result.hits[0].text, "中文字符串");
        assert!(result.hits[0].terminated);
        // Non-CJK runs never need it; `terminated` still reports the end.
        let latin = scan_one_with(
            &utf16("plain", false),
            &Options {
                encodings: UTF16_LE,
                ..Options::default()
            },
        );
        assert_eq!(latin.hits.len(), 1);
        assert!(latin.hits[0].terminated);
    }

    #[test]
    fn hits_never_cross_regions() {
        let bytes = b"\0\0hel lo world\0";
        let (first, second) = bytes.split_at(5);
        let regions = [
            Region {
                tag: RegionTag::Section { index: 0 },
                file_offset: 0,
                bytes: first,
            },
            Region {
                tag: RegionTag::Section { index: 1 },
                file_offset: 5,
                bytes: second,
            },
        ];
        let result = scan(&regions, &Options::default(), Cancellation::NEVER).unwrap();
        assert_eq!(result.hits.len(), 1);
        assert_eq!(result.hits[0].text, " lo world");
        assert_eq!((result.hits[0].region, result.hits[0].file_offset), (1, 5));
        assert!(
            scan_one(bytes)
                .hits
                .iter()
                .any(|hit| hit.text == "hel lo world")
        );
        // A wide string cut by the boundary yields only whole runs inside each
        // region.
        let wide = layout(24, &[(2, &utf16("abcdefgh", false))]);
        let (first, second) = wide.split_at(10);
        let regions = [
            Region {
                tag: RegionTag::Headers,
                file_offset: 0,
                bytes: first,
            },
            Region {
                tag: RegionTag::Overlay,
                file_offset: 10,
                bytes: second,
            },
        ];
        let result = scan(&regions, &Options::default(), Cancellation::NEVER).unwrap();
        let hits: Vec<(usize, String)> = result
            .hits
            .iter()
            .map(|hit| (hit.region, hit.text.clone()))
            .collect();
        assert_eq!(hits, vec![(0, s("abcd")), (1, s("efgh"))]);
        for hit in &result.hits {
            let region = &regions[hit.region];
            assert!(hit.file_offset >= region.file_offset);
            assert!(hit.file_offset + hit.size <= region.file_offset + region.bytes.len());
        }
        assert_eq!(result.coverage.regions.len(), 2);
        assert_eq!(result.coverage.regions[1].tag, RegionTag::Overlay);
    }

    #[test]
    fn budget_stops_are_counted() {
        let bytes = b"one1\0two2\0three\0four4\0five5\0";
        let second = b"\0sixth region\0";
        let regions = [
            buffer(bytes),
            Region {
                tag: RegionTag::Overlay,
                file_offset: bytes.len(),
                bytes: second,
            },
        ];
        let mut options = Options::default();
        options.limits.max_items = 2;
        let result = scan(&regions, &options, Cancellation::NEVER).unwrap();
        let texts: Vec<&str> = result.hits.iter().map(|hit| hit.text.as_str()).collect();
        assert_eq!(texts, vec!["one1", "two2"]);
        assert_eq!(result.coverage.omitted(Limit::Items), 1);
        assert_eq!(result.coverage.kept, 2);
        assert_eq!(result.coverage.regions[0].stopped_at, Some(10));
        assert!(result.coverage.regions[1].skipped);
        assert!(result.coverage.regions[1].scanned.is_empty());

        let mut options = Options::default();
        options.limits.max_text_units = 5;
        let long = "x".repeat(40);
        let result = scan_one_with(long.as_bytes(), &options);
        assert_eq!(result.hits.len(), 1);
        assert_eq!(result.hits[0].text, "xxxxx");
        assert_eq!(result.hits[0].units, 40);
        assert!(result.hits[0].truncated);
        assert_eq!(result.coverage.omitted(Limit::TextUnits), 1);

        // A chain of overlapping candidates longer than the cluster limit is
        // resolved early; the kept hits still never overlap.
        // Misread UTF-16 runs bridge the names, so candidates chain.
        let mut options = Options::default();
        options.limits.max_cluster = 2;
        let chained = b"abcd\0efgh\0ijkl\0mnopqr\0stuvwxy\0\0\0";
        let result = scan_one_with(chained, &options);
        assert!(result.coverage.omitted(Limit::Cluster) > 0);
        assert_no_overlaps(&result.hits);
        let full = scan_one(chained);
        assert_eq!(full.coverage.omitted(Limit::Cluster), 0);
        assert_no_overlaps(&full.hits);
        let names: Vec<&str> = full.hits.iter().map(|hit| hit.text.as_str()).collect();
        assert_eq!(names, vec!["abcd", "efgh", "ijkl", "mnopqr", "stuvwxy"]);
        assert!(full.coverage.dropped(DropRule::Overlap) > 0);

        // Bytes scanned are reported per encoding.
        let coverage = scan_one(b"abcdefgh").coverage;
        assert_eq!(coverage.regions[0].scanned.len(), 6);
        assert!(
            coverage.regions[0]
                .scanned
                .iter()
                .all(|entry| entry.bytes == 8)
        );
    }

    fn scan_one_with(bytes: &[u8], options: &Options) -> Scan {
        scan(&[buffer(bytes)], options, Cancellation::NEVER).unwrap()
    }

    fn assert_no_overlaps(hits: &[Hit]) {
        for pair in hits.windows(2) {
            if pair[0].region == pair[1].region {
                assert!(
                    pair[0].file_offset + pair[0].size <= pair[1].file_offset,
                    "{pair:?}"
                );
            }
        }
    }

    #[test]
    fn encodings_can_be_turned_off() {
        let mut bytes = b"\0plain ascii\0".to_vec();
        bytes.extend("\u{e9}t\u{e9} d'or\0".as_bytes());
        bytes.extend([0, 0]);
        while !bytes.len().is_multiple_of(4) {
            bytes.push(0);
        }
        let wide_at = bytes.len();
        bytes.extend(utf16("wide text", false));
        bytes.extend([0, 0]);
        let only_utf8 = Options {
            encodings: Encodings {
                utf8: true,
                ..Encodings::NONE
            },
            ..Options::default()
        };
        let hits = scan_one_with(&bytes, &only_utf8).hits;
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].encoding, Encoding::Utf8);
        let only_ascii = Options {
            encodings: Encodings {
                ascii: true,
                ..Encodings::NONE
            },
            ..Options::default()
        };
        let texts: Vec<String> = scan_one_with(&bytes, &only_ascii)
            .hits
            .into_iter()
            .map(|hit| hit.text)
            .collect();
        assert_eq!(texts, vec![s("plain ascii"), s(" d'or")]);
        let only_wide = Options {
            encodings: Encodings {
                utf16_le: true,
                ..Encodings::NONE
            },
            ..Options::default()
        };
        let hits = scan_one_with(&bytes, &only_wide).hits;
        assert_eq!(hits.len(), 1);
        assert_eq!(
            (hits[0].file_offset, hits[0].text.as_str()),
            (wide_at, "wide text")
        );
        let none = Options {
            encodings: Encodings::NONE,
            ..Options::default()
        };
        assert!(scan_one_with(&bytes, &none).hits.is_empty());
        assert!(Encodings::ALL.contains(Encoding::Utf32Be));
        assert!(!Encodings::ALL.contains(Encoding::CodePage(1252)));
    }

    /// A deterministic xorshift stream.
    fn random_bytes(size: usize, mut state: u64) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(size);
        while bytes.len() < size {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            bytes.extend_from_slice(&state.to_le_bytes());
        }
        bytes.truncate(size);
        bytes
    }

    #[test]
    fn random_bytes_give_no_cjk_noise() {
        let bytes = random_bytes(64 * 1024, 0x2545_f491_4f6c_dd1d);
        let result = scan_one(&bytes);
        let wide: Vec<&Hit> = result
            .hits
            .iter()
            .filter(|hit| !matches!(hit.encoding, Encoding::Ascii | Encoding::Utf8))
            .collect();
        let cjk: Vec<&&Hit> = wide
            .iter()
            .filter(|hit| {
                hit.text
                    .chars()
                    .any(|c| encoding::script(c).is_some_and(Script::is_cjk))
            })
            .collect();
        let count = |encoding: Encoding| {
            result
                .hits
                .iter()
                .filter(|hit| hit.encoding == encoding)
                .count()
        };
        eprintln!(
            "random 64 KiB: ascii {} utf8 {} wide {} (cjk {}), dropped {:?}",
            count(Encoding::Ascii),
            count(Encoding::Utf8),
            wide.len(),
            cjk.len(),
            result.coverage.dropped
        );
        assert!(cjk.is_empty(), "{cjk:?}");
        assert!(result.coverage.dropped(DropRule::Unterminated) > 100);
        assert!(wide.len() <= 16, "{} wide hits: {wide:?}", wide.len());
    }

    fn mutation_seed() -> Vec<u8> {
        let mut seed = Vec::new();
        seed.extend(b"\0ascii text here\0");
        seed.extend("\u{feff}h\u{e9}llo w\u{f6}rld \u{4e2d}\u{6587}\0".as_bytes());
        while !seed.len().is_multiple_of(4) {
            seed.push(0);
        }
        seed.extend([0xff, 0xfe]);
        seed.extend(utf16("Wide Привет 中文字 ファイル\u{1f600}", false));
        seed.extend([0, 0]);
        seed.extend(utf16("big endian", true));
        seed.extend([0, 0]);
        while !seed.len().is_multiple_of(4) {
            seed.push(0);
        }
        seed.extend(utf32("utf-32 text", false));
        seed.extend([0; 4]);
        seed.extend(utf32("BE32 text", true));
        seed.extend([0; 4]);
        seed.extend(random_bytes(64, 0x9e37_79b9_7f4a_7c15));
        seed
    }

    fn check_invariants(regions: &[Region<'_>], options: &Options, result: &Scan) {
        let mut previous: Option<&Hit> = None;
        for hit in &result.hits {
            let region = &regions[hit.region];
            let local = hit.file_offset - region.file_offset;
            let bytes = &region.bytes[local..local + hit.size];
            if let Some(width) = hit.encoding.unit_bytes() {
                assert_eq!(hit.file_offset % width, 0, "{hit:?}");
            }
            let exact = decode_exact(hit.encoding, bytes, options.limits.max_text_units)
                .unwrap_or_else(|error| panic!("{hit:?}: {error}"));
            assert_eq!(exact.text, hit.text);
            assert_eq!(exact.units, hit.units);
            assert_eq!(exact.bom, hit.bom);
            assert_eq!(exact.truncated, hit.truncated);
            assert!(hit.text.chars().count() <= options.limits.max_text_units);
            assert!(hit.units >= options.min_cjk_units.min(options.min_units));
            if let Some(previous) = previous {
                assert!(
                    (previous.file_offset, previous.encoding, previous.region)
                        <= (hit.file_offset, hit.encoding, hit.region)
                );
            }
            previous = Some(hit);
        }
        let mut by_region: Vec<&Hit> = result.hits.iter().collect();
        by_region.sort_by_key(|hit| (hit.region, hit.file_offset));
        for pair in by_region.windows(2) {
            if pair[0].region == pair[1].region {
                assert!(pair[0].file_offset + pair[0].size <= pair[1].file_offset);
            }
        }
        assert!(result.hits.len() <= options.limits.max_items);
        assert_eq!(result.coverage.kept, result.hits.len() as u64);
    }

    #[test]
    fn byte_mutations_never_panic_and_keep_invariants() {
        let seed = mutation_seed();
        let baseline = scan_one(&seed);
        assert!(baseline.hits.len() >= 7, "{:?}", baseline.hits);
        let options = Options {
            limits: Limits {
                max_items: 64,
                max_text_units: 12,
                max_cluster: 8,
            },
            ..Options::default()
        };
        for (case, bytes) in
            crate::test_mutations::byte_mutations(&seed, 4096, 0x5bd1_e995_2f3c_4a91).enumerate()
        {
            let split = case % (bytes.len() + 1);
            let (first, second) = bytes.split_at(split);
            let regions = [
                Region {
                    tag: RegionTag::Section { index: 0 },
                    file_offset: 0,
                    bytes: first,
                },
                Region {
                    tag: RegionTag::Section { index: 1 },
                    file_offset: split,
                    bytes: second,
                },
            ];
            let result = scan(&regions, &options, Cancellation::NEVER).unwrap();
            check_invariants(&regions, &options, &result);
        }
    }

    #[test]
    fn scans_are_deterministic() {
        let seed = mutation_seed();
        let first = scan_one(&seed);
        let second = scan_one(&seed);
        assert_eq!(first, second);
        check_invariants(&[buffer(&seed)], &Options::default(), &first);
        // The seed ends with 64 random bytes; only the planted strings are
        // checked here.
        let planted = seed.len() - 64;
        let texts: Vec<(Encoding, &str)> = first
            .hits
            .iter()
            .filter(|hit| hit.file_offset < planted)
            .map(|hit| (hit.encoding, hit.text.as_str()))
            .collect();
        assert_eq!(
            texts,
            vec![
                (Encoding::Ascii, "ascii text here"),
                (Encoding::Utf8, "h\u{e9}llo w\u{f6}rld \u{4e2d}\u{6587}"),
                (Encoding::Utf16Le, "Wide "),
                (Encoding::Utf16Le, "Привет "),
                (Encoding::Utf16Le, "中文字 ファイル\u{1f600}"),
                (Encoding::Utf16Be, "big endian"),
                (Encoding::Utf32Le, "utf-32 text"),
                (Encoding::Utf32Be, "BE32 text"),
            ]
        );
        // Region order changes nothing but the region index.
        let (a, b) = seed.split_at(40);
        let forward = [
            buffer(a),
            Region {
                tag: RegionTag::Buffer,
                file_offset: 40,
                bytes: b,
            },
        ];
        let backward = [forward[1], forward[0]];
        let strip = |result: Scan| -> Vec<(usize, Encoding, String)> {
            result
                .hits
                .into_iter()
                .map(|hit| (hit.file_offset, hit.encoding, hit.text))
                .collect()
        };
        assert_eq!(
            strip(scan(&forward, &Options::default(), Cancellation::NEVER).unwrap()),
            strip(scan(&backward, &Options::default(), Cancellation::NEVER).unwrap())
        );
    }

    #[test]
    fn cancellation_stops_a_scan() {
        let bytes = vec![b'a'; 64 * 1024];
        let cancelled = || true;
        assert!(
            scan(
                &[buffer(&bytes)],
                &Options::default(),
                Cancellation::new(&cancelled)
            )
            .is_err()
        );
        let calls = std::cell::Cell::new(0u32);
        let later = || {
            calls.set(calls.get() + 1);
            calls.get() > 3
        };
        assert!(
            scan(
                &[buffer(&bytes)],
                &Options::default(),
                Cancellation::new(&later)
            )
            .is_err()
        );
    }
}
