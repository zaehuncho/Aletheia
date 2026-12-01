//! Image placement and references for the string report (suite plan T18
//! §4.1, §4.3, §4.9; work package T18-P2).
//!
//! [`run`] is the `strings::run` seam: it cuts the file into disjoint tagged
//! regions, scans them with [`scan::scan`], and turns each hit into a
//! [`Form::Literal`] [`StringItem`] whose span and references come from the
//! same `triage::evidence::Index` that `--pe-triage` uses, so both reports
//! agree on placement. [`place`] returns the same report together with the
//! reference-scan coverage and warnings, which the v1 report model has no
//! field for.
//!
//! Regions ([`partition`]): every file byte belongs to exactly one region, the
//! first of these that covers it:
//! 1. a resource payload, by its index in the `pe_metadata` resource listing;
//! 2. the headers, `0..SizeOfHeaders`;
//! 3. a section's raw data, by section-table order (a byte claimed by two
//!    overlapping sections goes to the earlier one);
//! 4. the overlay, from the end of the last raw section (or the headers) to
//!    the end of the file.
//!
//! Bytes inside the image that none of these covers (a gap between the
//! headers and the first raw section, or between sections) are scanned as
//! [`RegionTag::Buffer`] regions, so no file byte goes unscanned. A section
//! split by a resource payload yields one region on each side, each tagged
//! with the section. Hits never cross a region boundary ([`scan`]'s rule).
//! A file that is not a valid PE, or bytes that differ from the snapshot, are
//! one `Buffer` region with no RVAs and no references.
//!
//! Every item is a bounded decode of file bytes, so its claim is
//! [`Claim::bounded_decode`]. `in_overlay` and `in_resource` follow the
//! region tag; `in_library` waits for T05's library mask.
//!
//! Hostile input: section and header bounds are clamped to the file with
//! checked arithmetic, the region list is bounded by the section count plus
//! the resource listing's own entry budget, and every loop checks
//! cancellation. Nothing here executes or writes the sample.

use super::model::{Claim, Flags, Form, MAX_ITEMS, MAX_TEXT_UNITS, RegionTag, Report, StringItem};
use super::scan::{self, Hit, Region};
use crate::analysis::AnalysisSnapshot;
use crate::cancellation::{Cancellation, Cancelled};
use crate::pe::{PeInfo, metadata::Span};
use crate::triage::evidence::{self, Index};
use crate::triage::{ReferenceScan, References};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::ops::Range;

const CHECK_INTERVAL: usize = 4_096;

/// Options for [`run`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Options {
    /// Scanner encodings, minimums, and limits. `max_items` and
    /// `max_text_units` are capped at the report's own limits
    /// ([`MAX_ITEMS`], [`MAX_TEXT_UNITS`]) so the result always reads back
    /// through `Report::from_json`.
    pub scan: scan::Options,
}

/// A report with the evidence the v1 model does not carry.
#[derive(Debug, Clone)]
pub struct Placement {
    pub report: Report,
    /// The instruction scan behind every item's references, so "no
    /// reference" is scoped to what was decoded.
    pub reference_scan: ReferenceScan,
    pub warnings: Vec<String>,
}

/// One region of the file and its tag.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Piece {
    pub tag: RegionTag,
    pub file_offset: usize,
    pub size: usize,
}

impl Piece {
    pub fn file_range(&self) -> Range<usize> {
        self.file_offset..self.file_offset + self.size
    }
}

/// `strings::run`: the `aletheia.strings` v1 report of `raw`, the bytes of
/// `snapshot`, schema [`SCHEMA_VERSION`](super::model::SCHEMA_VERSION).
pub fn run(
    snapshot: &AnalysisSnapshot,
    raw: &[u8],
    options: &Options,
    cancel: Cancellation<'_>,
) -> Result<Report, Cancelled> {
    place(snapshot, raw, options, cancel).map(|placement| placement.report)
}

/// [`run`], with the reference-scan coverage and warnings.
pub fn place(
    snapshot: &AnalysisSnapshot,
    raw: &[u8],
    options: &Options,
    cancel: Cancellation<'_>,
) -> Result<Placement, Cancelled> {
    cancel.check()?;
    let scan_options = capped(&options.scan);
    let mut warnings = Vec::new();
    let unplaced = if !snapshot.matches_bytes(raw) {
        Some(
            "The bytes differ from the analysis snapshot; they were scanned as one buffer \
             without PE placement or references.",
        )
    } else if !snapshot.pe.ok {
        Some("The file is not a valid PE; it was scanned as one buffer without references.")
    } else {
        None
    };
    if let Some(warning) = unplaced {
        warnings.push(warning.into());
        let pieces = whole_buffer(raw.len());
        let scanned = scan::scan(&regions(raw, &pieces), &scan_options, cancel)?;
        let sample_sha256 = sha256_hex(raw, cancel)?;
        let report = assemble(sample_sha256, scanned, &pieces, cancel, |hit| {
            (
                Span {
                    rva: None,
                    file_offset: hit.file_offset,
                    size: hit.size,
                },
                References::default(),
            )
        })?;
        return Ok(Placement {
            report,
            reference_scan: ReferenceScan::default(),
            warnings,
        });
    }

    let payloads: Vec<Option<Span>> = snapshot
        .pe_metadata(cancel)?
        .resources
        .into_iter()
        .map(|resource| resource.payload)
        .collect();
    let pieces = partition(&snapshot.pe, &payloads, raw.len(), cancel)?;
    let code = evidence::scan(snapshot, &mut warnings, cancel)?;
    let index = Index::new(
        raw,
        &snapshot.pe,
        &snapshot.x64_function_table,
        &code,
        cancel,
    )?;
    let scanned = scan::scan(&regions(raw, &pieces), &scan_options, cancel)?;
    let sample_sha256 = snapshot.sha256(cancel)?.to_owned();
    let report = assemble(sample_sha256, scanned, &pieces, cancel, |hit| {
        let range = hit.file_range();
        (index.span(range.clone()), index.references(range))
    })?;
    Ok(Placement {
        report,
        reference_scan: code.coverage,
        warnings,
    })
}

fn capped(options: &scan::Options) -> scan::Options {
    let mut options = *options;
    options.limits.max_items = options.limits.max_items.min(MAX_ITEMS);
    options.limits.max_text_units = options.limits.max_text_units.min(MAX_TEXT_UNITS);
    options
}

fn regions<'a>(raw: &'a [u8], pieces: &[Piece]) -> Vec<Region<'a>> {
    pieces
        .iter()
        .map(|piece| Region {
            tag: piece.tag,
            file_offset: piece.file_offset,
            bytes: &raw[piece.file_range()],
        })
        .collect()
}

fn assemble(
    sample_sha256: String,
    scanned: scan::Scan,
    pieces: &[Piece],
    cancel: Cancellation<'_>,
    mut locate: impl FnMut(&Hit) -> (Span, References),
) -> Result<Report, Cancelled> {
    let scan::Scan { hits, coverage } = scanned;
    let mut items = Vec::with_capacity(hits.len());
    for (position, hit) in hits.into_iter().enumerate() {
        if position % CHECK_INTERVAL == 0 {
            cancel.check()?;
        }
        let (span, references) = locate(&hit);
        let tag = pieces[hit.region].tag;
        let mut item = StringItem::new(
            Form::Literal,
            hit.encoding,
            hit.text,
            hit.units,
            hit.truncated,
            vec![span],
            Claim::bounded_decode(),
        );
        item.references = references;
        item.flags = Flags {
            in_overlay: tag == RegionTag::Overlay,
            in_resource: matches!(tag, RegionTag::Resource { .. }),
            ..Flags::default()
        };
        items.push(item);
    }
    Ok(Report::new(sample_sha256, items, coverage))
}

fn sha256_hex(raw: &[u8], cancel: Cancellation<'_>) -> Result<String, Cancelled> {
    let mut digest = Sha256::new();
    for chunk in raw.chunks(1024 * 1024) {
        cancel.check()?;
        digest.update(chunk);
    }
    Ok(digest
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

/// Splits a file of `len` bytes into disjoint tagged regions in file order
/// (see the module documentation). `payloads` is the resource listing's
/// payload spans by listing index. A PE that did not parse is one `Buffer`
/// region.
pub fn partition(
    pe: &PeInfo,
    payloads: &[Option<Span>],
    len: usize,
    cancel: Cancellation<'_>,
) -> Result<Vec<Piece>, Cancelled> {
    if !pe.ok {
        return Ok(whole_buffer(len));
    }
    let sections: Vec<(u32, u32)> = pe
        .sections
        .iter()
        .map(|section| (section.raw_ptr, section.raw_size))
        .collect();
    let payloads: Vec<Option<(usize, usize)>> = payloads
        .iter()
        .map(|payload| payload.map(|span| (span.file_offset, span.size)))
        .collect();
    layout(len, pe.size_of_headers, &sections, &payloads, cancel)
}

fn whole_buffer(len: usize) -> Vec<Piece> {
    if len == 0 {
        return Vec::new();
    }
    vec![Piece {
        tag: RegionTag::Buffer,
        file_offset: 0,
        size: len,
    }]
}

/// A byte range one source claims, with the rank that orders claims on the
/// same byte (lower wins).
struct Claimed {
    rank: (u8, u32),
    tag: RegionTag,
    start: usize,
    end: usize,
}

/// The pure core of [`partition`]: `sections` are (raw pointer, raw size) in
/// table order and `payloads` (file offset, size) in listing order.
fn layout(
    len: usize,
    size_of_headers: u32,
    sections: &[(u32, u32)],
    payloads: &[Option<(usize, usize)>],
    cancel: Cancellation<'_>,
) -> Result<Vec<Piece>, Cancelled> {
    let clamp = |start: usize, size: usize| (start.min(len), start.saturating_add(size).min(len));
    let mut claims = Vec::new();
    for (index, payload) in payloads.iter().enumerate() {
        let (Some((offset, size)), Ok(index)) = (*payload, u32::try_from(index)) else {
            continue;
        };
        let (start, end) = clamp(offset, size);
        claims.push(Claimed {
            rank: (0, index),
            tag: RegionTag::Resource { index },
            start,
            end,
        });
    }
    let headers = size_of_headers as usize;
    claims.push(Claimed {
        rank: (1, 0),
        tag: RegionTag::Headers,
        start: 0,
        end: headers.min(len),
    });
    // The overlay starts where the metadata report's does: after the last
    // raw byte any section or the headers declare, even past the file end.
    let mut image_end = headers;
    for (index, &(raw_ptr, raw_size)) in sections.iter().enumerate() {
        if raw_size == 0 {
            continue;
        }
        image_end = image_end.max((raw_ptr as usize).saturating_add(raw_size as usize));
        let Ok(index) = u16::try_from(index) else {
            continue;
        };
        let (start, end) = clamp(raw_ptr as usize, raw_size as usize);
        claims.push(Claimed {
            rank: (2, u32::from(index)),
            tag: RegionTag::Section { index },
            start,
            end,
        });
    }
    claims.push(Claimed {
        rank: (3, 0),
        tag: RegionTag::Overlay,
        start: image_end.min(len),
        end: len,
    });
    claims.retain(|claim| claim.start < claim.end);

    let mut points: Vec<usize> = Vec::with_capacity(claims.len() * 2 + 2);
    points.push(0);
    points.push(len);
    for claim in &claims {
        points.push(claim.start);
        points.push(claim.end);
    }
    points.sort_unstable();
    points.dedup();
    let mut by_start: Vec<usize> = (0..claims.len()).collect();
    by_start.sort_unstable_by_key(|&claim| claims[claim].start);
    let mut by_end = by_start.clone();
    by_end.sort_unstable_by_key(|&claim| claims[claim].end);

    let mut pieces: Vec<Piece> = Vec::new();
    let mut active = BTreeSet::new();
    let (mut opened, mut closed) = (0, 0);
    for (step, window) in points.windows(2).enumerate() {
        if step % CHECK_INTERVAL == 0 {
            cancel.check()?;
        }
        let (start, end) = (window[0], window[1]);
        while let Some(&claim) = by_end.get(closed).filter(|&&c| claims[c].end <= start) {
            active.remove(&(claims[claim].rank, claim));
            closed += 1;
        }
        while let Some(&claim) = by_start.get(opened).filter(|&&c| claims[c].start <= start) {
            if claims[claim].end > start {
                active.insert((claims[claim].rank, claim));
            }
            opened += 1;
        }
        let tag = active
            .first()
            .map_or(RegionTag::Buffer, |&(_, claim)| claims[claim].tag);
        match pieces.last_mut() {
            Some(last) if last.tag == tag && last.file_offset + last.size == start => {
                last.size += end - start;
            }
            _ => pieces.push(Piece {
                tag,
                file_offset: start,
                size: end - start,
            }),
        }
    }
    Ok(pieces)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_mutations::byte_mutations;
    use crate::test_pe_builder::{CODE, PeBuilder, RDATA};
    use RegionTag::{Buffer, Headers, Overlay, Resource, Section};

    fn piece(tag: RegionTag, file_offset: usize, size: usize) -> Piece {
        Piece {
            tag,
            file_offset,
            size,
        }
    }

    fn cut(
        len: usize,
        headers: u32,
        sections: &[(u32, u32)],
        payloads: &[Option<(usize, usize)>],
    ) -> Vec<Piece> {
        layout(len, headers, sections, payloads, Cancellation::NEVER).unwrap()
    }

    /// The pieces cover `0..len` in order, without gaps or overlaps.
    fn assert_partition(pieces: &[Piece], len: usize) {
        let mut cursor = 0;
        for piece in pieces {
            assert_eq!(piece.file_offset, cursor, "{pieces:?}");
            assert_ne!(piece.size, 0, "{pieces:?}");
            cursor += piece.size;
        }
        assert_eq!(cursor, len, "{pieces:?}");
    }

    #[test]
    fn ordinary_layout_splits_headers_sections_resources_and_overlay() {
        let pieces = cut(
            0x1000,
            0x400,
            &[(0x400, 0x200), (0x600, 0x400)],
            &[Some((0x700, 0x40)), None],
        );
        assert_eq!(
            pieces,
            [
                piece(Headers, 0, 0x400),
                piece(Section { index: 0 }, 0x400, 0x200),
                piece(Section { index: 1 }, 0x600, 0x100),
                piece(Resource { index: 0 }, 0x700, 0x40),
                piece(Section { index: 1 }, 0x740, 0x2c0),
                piece(Overlay, 0xa00, 0x600),
            ]
        );
    }

    #[test]
    fn hostile_bounds_are_clamped_and_gaps_scanned_as_buffers() {
        // A gap after the headers, a section overlapping the headers, two
        // overlapping sections, an empty section, a section past the end of
        // the file, and a resource payload that runs past the end.
        let pieces = cut(
            0x900,
            0x300,
            &[
                (0x200, 0x200),
                (0x500, 0x200),
                (0x600, 0x200),
                (0x10, 0),
                (0x800, 0xffff_ffff),
            ],
            &[Some((0x880, 0x1000))],
        );
        assert_partition(&pieces, 0x900);
        assert_eq!(
            pieces,
            [
                piece(Headers, 0, 0x300),
                piece(Section { index: 0 }, 0x300, 0x100),
                piece(Buffer, 0x400, 0x100),
                piece(Section { index: 1 }, 0x500, 0x200),
                piece(Section { index: 2 }, 0x700, 0x100),
                piece(Section { index: 4 }, 0x800, 0x80),
                piece(Resource { index: 0 }, 0x880, 0x80),
            ]
        );
        // The section past the end leaves no overlay.
        assert!(pieces.iter().all(|piece| piece.tag != Overlay));
        // A second listing entry for the same payload claims nothing.
        let duplicate = cut(0x400, 0x200, &[(0x200, 0x200)], &[Some((0x280, 0x10)); 2]);
        assert_eq!(
            duplicate,
            [
                piece(Headers, 0, 0x200),
                piece(Section { index: 0 }, 0x200, 0x80),
                piece(Resource { index: 0 }, 0x280, 0x10),
                piece(Section { index: 0 }, 0x290, 0x170),
            ]
        );
        assert!(cut(0, 0x200, &[(0x200, 0x200)], &[]).is_empty());
        assert_eq!(cut(0x100, 0x400, &[], &[]), [piece(Headers, 0, 0x100)]);
    }

    #[test]
    fn non_pe_input_is_one_buffer_without_rvas_or_references() {
        let mut raw = vec![0u8; 64];
        raw[8..20].copy_from_slice(b"plain buffer");
        let snapshot = AnalysisSnapshot::from_bytes(raw.clone());
        let placement = place(&snapshot, &raw, &Options::default(), Cancellation::NEVER).unwrap();
        let report = &placement.report;
        assert_eq!(report.coverage.regions.len(), 1);
        assert_eq!(report.coverage.regions[0].tag, Buffer);
        let [item] = report.items.as_slice() else {
            panic!("{:?}", report.items)
        };
        assert_eq!(item.text, "plain buffer");
        assert_eq!(
            item.bytes,
            [Span {
                rva: None,
                file_offset: 8,
                size: 12
            }]
        );
        assert_eq!(item.references, References::default());
        assert!(item.flags.is_empty());
    }

    #[test]
    fn bytes_that_differ_from_the_snapshot_get_no_placement() {
        let mut builder = PeBuilder::pe32_plus();
        let text = builder.section(".text", &[0xc3], CODE);
        builder.entry(text, 0);
        builder.section(".rdata", b"\0\0\0\0Section literal text\0", RDATA);
        let built = builder.build();
        let snapshot = AnalysisSnapshot::from_bytes(built.bytes.clone());
        let mut other = built.bytes.clone();
        other.push(0);
        let placement = place(&snapshot, &other, &Options::default(), Cancellation::NEVER).unwrap();
        assert_eq!(placement.warnings.len(), 1);
        let report = &placement.report;
        assert_eq!(report.coverage.regions.len(), 1);
        assert_eq!(report.coverage.regions[0].tag, Buffer);
        assert_eq!(
            report.sample_sha256,
            sha256_hex(&other, Cancellation::NEVER).unwrap()
        );
        let item = report
            .items
            .iter()
            .find(|item| item.text == "Section literal text")
            .unwrap();
        assert_eq!(item.bytes[0].rva, None);
        assert_eq!(item.references.reference_count, 0);
    }

    #[test]
    fn report_limits_are_capped_at_the_model_limits() {
        let mut options = scan::Options::default();
        options.limits.max_items = usize::MAX;
        options.limits.max_text_units = usize::MAX;
        let options = capped(&options);
        assert_eq!(options.limits.max_items, MAX_ITEMS);
        assert_eq!(options.limits.max_text_units, MAX_TEXT_UNITS);
    }

    #[test]
    fn cancellation_stops_the_run() {
        let raw = vec![b'A'; 64];
        let snapshot = AnalysisSnapshot::from_bytes(raw.clone());
        let cancelled = || true;
        assert!(
            run(
                &snapshot,
                &raw,
                &Options::default(),
                Cancellation::new(&cancelled)
            )
            .is_err()
        );
    }

    #[test]
    fn mutated_images_keep_disjoint_regions_and_in_bounds_items() {
        let mut builder = PeBuilder::pe32_plus();
        let mut code = vec![0x48, 0x8d, 0x0d];
        code.extend((0x2004i32 - 0x1007).to_le_bytes());
        code.push(0xc3);
        let text = builder.section(".text", &code, CODE);
        builder.entry(text, 0);
        builder.section(".rdata", b"\0\0\0\0Section literal text\0", RDATA);
        let mut payload = b"Resource payload\0".to_vec();
        payload.extend("Wide".encode_utf16().flat_map(u16::to_le_bytes));
        builder.rcdata(3, &payload);
        builder.overlay(b"Overlay text\0");
        let seed = builder.build().bytes;
        for (case, bytes) in byte_mutations(&seed, 4_096, 0x7318_0002).enumerate() {
            let snapshot = AnalysisSnapshot::from_bytes(bytes.clone());
            let placement =
                place(&snapshot, &bytes, &Options::default(), Cancellation::NEVER).unwrap();
            let report = placement.report;
            let regions = &report.coverage.regions;
            let mut cursor = 0;
            for region in regions {
                assert_eq!(region.file_offset, cursor, "case {case}");
                cursor += region.size;
            }
            assert_eq!(cursor, bytes.len(), "case {case}");
            for item in &report.items {
                let span = item.bytes[0];
                let end = span.file_offset + span.size;
                assert!(end <= bytes.len(), "case {case}");
                assert!(
                    regions.iter().any(|region| {
                        region.file_offset <= span.file_offset
                            && end <= region.file_offset + region.size
                    }),
                    "case {case}: {item:?} crosses a region"
                );
                assert!(item.references.references.iter().all(|reference| {
                    (span.file_offset..end).contains(&reference.target_file_offset)
                }));
            }
            let json = serde_json::to_vec(&report).unwrap();
            assert_eq!(Report::from_json(&json).unwrap(), report, "case {case}");
        }
    }
}
