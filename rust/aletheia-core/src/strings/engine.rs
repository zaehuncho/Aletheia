//! Engine stage 1 "Strings" (suite plan 22, T22-P2): the facade that turns
//! one [`image::place`] run into an [`EngineSection`] with completeness,
//! budgets, and coded diagnostics.
//!
//! [`analyze`] scans only a valid PE, over the snapshot's own pinned bytes,
//! so every item has image placement; bytes that are not a PE give
//! `unsupported` without scanning (the library's unplaced buffer scan stays
//! behind [`image::place`] for a later stage). Completeness comes from the
//! report, the reference-scan data, and the snapshot's section table, never
//! from warning text:
//! - `failed`, value `None`: cancellation (`strings.cancelled`), or the
//!   snapshot's pinned bytes could not be read (`strings.input.unreadable`);
//! - `unsupported`: not a valid PE (`strings.input.not_pe`), value `None`;
//! - `partial`: a scan limit cut the report (`strings.limit.*`), or the
//!   reference scan did not cover all code (`strings.references.*` other than
//!   `no_code` and `note`), including an executable section left unmapped
//!   because its address overflows u64 (`strings.references.unmapped_section`)
//!   and any reference-scan stop reason (`strings.references.scan_stopped`);
//! - `complete`: none of these. Informational diagnostics
//!   (`strings.references.no_code`, and every library warning verbatim as
//!   `strings.references.note`) never change completeness.
//!
//! Budget counters keep `used` and `limit` in the same unit, and a counter
//! of events (truncations, early cluster resolutions) has no `limit`.
//! `covered_bytes` counts the bytes whose strings the report holds in full:
//! each unskipped region up to its `stopped_at` (all of it when it did not
//! stop), skipped regions not at all. It is not the sum of
//! `coverage.regions[].scanned[].bytes`, which counts per encoding.
//! `mapped_code_bytes` counts the executable bytes the x86/x64 reference
//! scan actually mapped, recomputed from the section table the way the scan
//! maps them (0 for other machines), not the executable total.

use super::image::{self, Placement};
use super::model::{Limit, MAX_ITEMS, Report};
use super::scan;
use crate::analysis::{AnalysisSnapshot, MAX_MAPPED_CODE_BYTES};
use crate::cancellation::Cancellation;
use crate::engines::{
    EngineBudget, EngineCompleteness, EngineDiagnostic, EngineSection, STRINGS_SCHEMA,
};
use crate::pe::Section;
use crate::triage::evidence::{MAX_INSTRUCTIONS, MAX_REFERENCES_PER_HIT, MAX_ROOTS};

/// The engine stage this facade implements.
pub const STAGE: u16 = STRINGS_SCHEMA.stage;

const MACHINE_I386: u16 = 0x014c;
const MACHINE_AMD64: u16 = 0x8664;

/// Stage-1 request. Only the item limit is caller-settable; encodings,
/// minimum lengths, and the stored-text limit are the scanner defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Request {
    /// Most items in the report, `1..=MAX_ITEMS`. Out-of-range values are
    /// clamped; callers should reject them first.
    pub max_items: usize,
}

impl Request {
    pub const DEFAULT: Self = Self {
        max_items: MAX_ITEMS,
    };
    /// The accepted `max_items` range.
    pub const MAX_ITEMS_RANGE: std::ops::RangeInclusive<usize> = 1..=MAX_ITEMS;

    /// `max_items` clamped into [`Request::MAX_ITEMS_RANGE`].
    pub fn effective_max_items(&self) -> usize {
        self.max_items.clamp(1, MAX_ITEMS)
    }

    fn options(&self) -> image::Options {
        let mut scan = scan::Options::default();
        scan.limits.max_items = self.effective_max_items();
        image::Options { scan }
    }
}

impl Default for Request {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Runs stage 1 over `snapshot`. Never panics on hostile input; the value is
/// `Some` exactly when the completeness is `complete` or `partial`.
pub fn analyze(
    snapshot: &AnalysisSnapshot,
    request: &Request,
    cancel: Cancellation<'_>,
) -> EngineSection<Report> {
    if !snapshot.pe.ok {
        return not_pe(snapshot.pe.error.as_deref());
    }
    // The full pinned range always exists; the fallback only avoids a panic.
    let Some(raw) = snapshot.file_bytes(0..snapshot.byte_len()) else {
        return section(
            EngineCompleteness::Failed,
            Vec::new(),
            vec![diagnostic(
                "strings.input.unreadable",
                "The snapshot bytes could not be read.".to_owned(),
            )],
            None,
        );
    };
    match image::place(snapshot, raw, &request.options(), cancel) {
        Ok(placement) => summarize(snapshot, request, placement),
        Err(_) => section(
            EngineCompleteness::Failed,
            Vec::new(),
            vec![diagnostic(
                "strings.cancelled",
                "The strings scan was cancelled.".to_owned(),
            )],
            None,
        ),
    }
}

/// The `unsupported` section [`analyze`] returns for bytes that are not a
/// PE, for callers that refuse an input before building a snapshot (a
/// recovered `.alrec` or fixture-VM artifact, a Java class): no budgets,
/// value `None`, one `strings.input.not_pe` diagnostic.
pub fn unsupported_input() -> EngineSection<Report> {
    not_pe(None)
}

/// `analyze`'s non-PE section; `detail` is the PE parser's error, appended
/// to the message when known.
fn not_pe(detail: Option<&str>) -> EngineSection<Report> {
    let message = match detail {
        Some(error) => format!("{NOT_PE_MESSAGE}: {error}"),
        None => format!("{NOT_PE_MESSAGE}."),
    };
    section(
        EngineCompleteness::Unsupported,
        Vec::new(),
        vec![diagnostic("strings.input.not_pe", message)],
        None,
    )
}

const NOT_PE_MESSAGE: &str = "strings stage 1 requires a PE image";

fn summarize(
    snapshot: &AnalysisSnapshot,
    request: &Request,
    placement: Placement,
) -> EngineSection<Report> {
    let Placement {
        report,
        reference_scan,
        warnings,
    } = placement;
    let coverage = &report.coverage;
    let max_items = request.effective_max_items();
    let pe = &snapshot.pe;

    let regions = coverage.regions.len();
    let skipped = coverage
        .regions
        .iter()
        .filter(|region| region.skipped)
        .count();
    let stopped_at = coverage.regions.iter().find_map(|region| region.stopped_at);
    let stopped = coverage
        .regions
        .iter()
        .filter(|region| region.stopped_at.is_some())
        .count();
    // Bytes whose strings the report holds in full: a stopped region counts
    // up to its stop offset, a skipped region not at all.
    let covered_bytes = coverage
        .regions
        .iter()
        .filter(|region| !region.skipped)
        .map(|region| match region.stopped_at {
            Some(at) => at.saturating_sub(region.file_offset).min(region.size),
            None => region.size,
        })
        .fold(0u64, |sum, size| sum.saturating_add(count(size)));
    let executable_bytes = pe
        .sections
        .iter()
        .filter(|section| section.executable)
        .fold(0u64, |sum, section| {
            sum.saturating_add(u64::from(section.raw_size))
        });
    let has_code = executable_bytes != 0;
    let x86 = pe.machine == MACHINE_I386 || pe.machine == MACHINE_AMD64;
    let mapped_bytes = if x86 { mapped_code_bytes(snapshot) } else { 0 };
    let unmapped: Vec<&Section> = pe
        .sections
        .iter()
        .filter(|section| {
            section.executable && section.raw_size != 0 && !in_address_space(pe.image_base, section)
        })
        .collect();
    let listed = report
        .items
        .iter()
        .map(|item| item.references.references.len())
        .max()
        .unwrap_or(0);
    let truncated = coverage.omitted(Limit::TextUnits);
    let clusters = coverage.omitted(Limit::Cluster);

    let budget_used = vec![
        budget("items", coverage.kept, "items", Some(count(max_items))),
        budget("truncated_strings", truncated, "strings", None),
        budget("overlap_cluster_early", clusters, "clusters", None),
        budget("covered_bytes", covered_bytes, "bytes", None),
        budget("regions_skipped", count(skipped), "regions", None),
        budget("regions_stopped", count(stopped), "regions", None),
        budget(
            "reference_roots",
            count(reference_scan.admitted_roots),
            "roots",
            Some(count(MAX_ROOTS)),
        ),
        budget(
            "reference_instructions",
            count(reference_scan.decoded_instructions),
            "instructions",
            Some(count(MAX_INSTRUCTIONS)),
        ),
        budget(
            "mapped_code_bytes",
            mapped_bytes,
            "bytes",
            Some(count(MAX_MAPPED_CODE_BYTES)),
        ),
        budget(
            "references_listed_per_string",
            count(listed),
            "references",
            Some(count(MAX_REFERENCES_PER_HIT)),
        ),
    ];

    let mut partial = Vec::new();
    if coverage.omitted(Limit::Items) > 0 {
        let at = stopped_at.map_or_else(String::new, |at| format!(" at file offset {at:#x}"));
        partial.push(diagnostic(
            "strings.limit.items",
            format!(
                "The {max_items}-item limit stopped the scan{at}; {skipped} of {regions} regions \
                 were not scanned."
            ),
        ));
    }
    if truncated > 0 {
        partial.push(diagnostic(
            "strings.limit.text_units",
            format!(
                "{truncated} strings were truncated to {} code points; their unit counts are \
                 complete.",
                super::model::MAX_TEXT_UNITS
            ),
        ));
    }
    if clusters > 0 {
        partial.push(diagnostic(
            "strings.limit.cluster",
            format!(
                "{clusters} overlap clusters reached the {}-candidate limit and were resolved \
                 early; an overlapping reading may have been dropped.",
                scan::MAX_CLUSTER
            ),
        ));
    }
    let mut informational = Vec::new();
    if !x86 {
        partial.push(diagnostic(
            "strings.references.unsupported_machine",
            format!(
                "References are decoded only for x86 and x64; PE machine {:#06x} has placement \
                 without references.",
                pe.machine
            ),
        ));
    } else {
        if executable_bytes > count(MAX_MAPPED_CODE_BYTES) {
            partial.push(diagnostic(
                "strings.references.code_budget",
                format!(
                    "Executable sections hold {executable_bytes} bytes, over the \
                     {MAX_MAPPED_CODE_BYTES}-byte mapped-code budget; references from the \
                     rest were not decoded."
                ),
            ));
        }
        if let Some(first) = unmapped.first() {
            partial.push(diagnostic(
                "strings.references.unmapped_section",
                format!(
                    "{} executable sections (first '{}' at RVA {:#x}) were not mapped for the \
                     reference scan: image base {:#x} plus the section address overflows u64; \
                     references from them were not decoded.",
                    unmapped.len(),
                    first.name,
                    first.vaddr,
                    pe.image_base
                ),
            ));
        }
        if let Some(reason) = reference_scan
            .diagnostics
            .as_ref()
            .and_then(|diagnostics| diagnostics.stop_reason)
        {
            partial.push(diagnostic(
                "strings.references.scan_stopped",
                format!(
                    "The reference scan stopped ({reason:?}) after {} instructions.",
                    reference_scan.decoded_instructions
                ),
            ));
        }
        if reference_scan.admitted_roots >= MAX_ROOTS {
            partial.push(diagnostic(
                "strings.references.root_budget",
                format!(
                    "The reference scan admitted its {MAX_ROOTS}-root budget of {} \
                     candidate roots.",
                    reference_scan.candidate_roots
                ),
            ));
        }
        if has_code && reference_scan.admitted_roots == 0 {
            partial.push(diagnostic(
                "strings.references.no_entry",
                "Executable code is present but no code entry was admitted; no references \
                 were decoded."
                    .to_owned(),
            ));
        }
        if !has_code {
            informational.push(diagnostic(
                "strings.references.no_code",
                "The image has no file-backed executable code, so no item has references."
                    .to_owned(),
            ));
        }
    }
    informational.extend(
        warnings
            .into_iter()
            .map(|warning| diagnostic("strings.references.note", warning)),
    );

    let completeness = if partial.is_empty() {
        EngineCompleteness::Complete
    } else {
        EngineCompleteness::Partial
    };
    partial.extend(informational);
    section(completeness, budget_used, partial, Some(report))
}

/// The `checked_add` test of `AnalysisSnapshot::mapped_regions`: the
/// section's virtual range, from `image_base`, ends inside u64.
fn in_address_space(image_base: u64, section: &Section) -> bool {
    image_base
        .checked_add(u64::from(section.vaddr))
        .is_some_and(|base| base.checked_add(u64::from(section.raw_size)).is_some())
}

/// Executable bytes the x86/x64 reference scan maps, computed from the
/// section table the way `triage::evidence::scan` picks the preferred
/// section and `AnalysisSnapshot::mapped_regions` maps around it: the
/// preferred section (executable, file-backed, within
/// [`MAX_MAPPED_CODE_BYTES`], and holding the entry point, else the first
/// such section) first, then every other executable section with raw bytes
/// in table order. A section is left out when it does not fit the remaining
/// budget or fails [`in_address_space`]. The result is 0 when no section is
/// preferred, the preferred section fails [`in_address_space`], or a mapped
/// section's raw range lies outside the file, because the scan then maps
/// nothing.
fn mapped_code_bytes(snapshot: &AnalysisSnapshot) -> u64 {
    let pe = &snapshot.pe;
    let raw_size = |section: &Section| usize::try_from(section.raw_size).unwrap_or(usize::MAX);
    let fits = |section: &Section| {
        section.executable && section.raw_size != 0 && raw_size(section) <= MAX_MAPPED_CODE_BYTES
    };
    let Some(selected) = pe
        .sections
        .iter()
        .position(|section| fits(section) && section.contains_rva(pe.entry_rva))
        .or_else(|| pe.sections.iter().position(fits))
    else {
        return 0;
    };
    let order =
        std::iter::once(selected).chain((0..pe.sections.len()).filter(|&index| index != selected));
    let mut mapped = 0usize;
    for index in order {
        let section = &pe.sections[index];
        if !section.executable || section.raw_size == 0 {
            continue;
        }
        let size = raw_size(section);
        if size > MAX_MAPPED_CODE_BYTES.saturating_sub(mapped) {
            continue;
        }
        if !in_address_space(pe.image_base, section) {
            if index == selected {
                return 0;
            }
            continue;
        }
        let start = usize::try_from(section.raw_ptr).unwrap_or(usize::MAX);
        if start
            .checked_add(size)
            .is_none_or(|end| end > snapshot.byte_len())
        {
            return 0;
        }
        mapped += size;
    }
    count(mapped)
}

fn section(
    completeness: EngineCompleteness,
    budget_used: Vec<EngineBudget>,
    diagnostics: Vec<EngineDiagnostic>,
    value: Option<Report>,
) -> EngineSection<Report> {
    EngineSection {
        schema: STRINGS_SCHEMA,
        completeness,
        budget_used,
        diagnostics,
        value,
    }
}

fn budget(metric: &'static str, used: u64, unit: &'static str, limit: Option<u64>) -> EngineBudget {
    EngineBudget {
        metric: metric.into(),
        used,
        unit: unit.into(),
        limit,
    }
}

fn diagnostic(code: &'static str, message: String) -> EngineDiagnostic {
    EngineDiagnostic {
        code: code.into(),
        message,
    }
}

fn count(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disasm::{DisassemblyDiagnostics, DisassemblyStopReason};
    use crate::pe::metadata::Span;
    use crate::strings::Encoding;
    use crate::test_pe_builder::{CODE, PeBuilder, RDATA, SCN_CNT_CODE, SCN_MEM_EXECUTE};
    use crate::triage::ReferenceKind;
    use std::cell::Cell;

    fn utf16(value: &str) -> Vec<u8> {
        value.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    fn lea(code: &mut Vec<u8>, modrm: u8, at: u32, target: u32) {
        let next = i64::from(at) + 7;
        code.extend([0x48, 0x8d, modrm]);
        code.extend(
            i32::try_from(i64::from(target) - next)
                .unwrap()
                .to_le_bytes(),
        );
    }

    /// The same bytes as `tests/strings_image.rs` `fixture()`.
    fn golden() -> Vec<u8> {
        let mut code = Vec::new();
        lea(&mut code, 0x0d, 0x1000, 0x2010);
        lea(&mut code, 0x15, 0x1007, 0x2040);
        code.push(0xc3);
        golden_with(None, &code, RDATA)
    }

    /// The golden layout with another image base, `.text` bytes, and
    /// `.rdata` characteristics.
    fn golden_with(image_base: Option<u64>, code: &[u8], rdata_flags: u32) -> Vec<u8> {
        let mut builder = PeBuilder::pe32_plus();
        if let Some(image_base) = image_base {
            builder.image_base(image_base);
        }
        let text = builder.section(".text", code, CODE);
        let mut rdata = vec![0u8; 0x80];
        rdata[0x10..0x24].copy_from_slice(b"Section literal text");
        let wide = utf16("Wide rdata text");
        rdata[0x40..0x40 + wide.len()].copy_from_slice(&wide);
        builder.section(".rdata", &rdata, rdata_flags);
        builder.entry(text, 0);
        let mut payload = b"Resource payload strings\0\0".to_vec();
        payload.extend(utf16("Wide resource"));
        payload.extend([0, 0]);
        builder.rcdata(7, &payload);
        builder.overlay(b"\0\0Overlay trailer text\0");
        builder.build().bytes
    }

    fn run(bytes: &[u8], request: &Request) -> EngineSection<Report> {
        let snapshot = AnalysisSnapshot::from_bytes(bytes.to_vec());
        analyze(&snapshot, request, Cancellation::NEVER)
    }

    fn codes(section: &EngineSection<Report>) -> Vec<String> {
        section
            .diagnostics
            .iter()
            .map(|diagnostic| diagnostic.code.to_string())
            .collect()
    }

    fn budgets(section: &EngineSection<Report>) -> Vec<(String, u64, String, Option<u64>)> {
        section
            .budget_used
            .iter()
            .map(|budget| {
                (
                    budget.metric.to_string(),
                    budget.used,
                    budget.unit.to_string(),
                    budget.limit,
                )
            })
            .collect()
    }

    fn expected_budgets(
        items: (u64, u64),
        covered: u64,
        skipped: u64,
        stopped: u64,
    ) -> Vec<(String, u64, String, Option<u64>)> {
        [
            ("items", items.0, "items", Some(items.1)),
            ("truncated_strings", 0, "strings", None),
            ("overlap_cluster_early", 0, "clusters", None),
            ("covered_bytes", covered, "bytes", None),
            ("regions_skipped", skipped, "regions", None),
            ("regions_stopped", stopped, "regions", None),
            ("reference_roots", 1, "roots", Some(512)),
            ("reference_instructions", 3, "instructions", Some(32_768)),
            ("mapped_code_bytes", 512, "bytes", Some(16_777_216)),
            (
                "references_listed_per_string",
                u64::from(items.0 > 3),
                "references",
                Some(8),
            ),
        ]
        .into_iter()
        .map(|(metric, used, unit, limit)| (metric.to_owned(), used, unit.to_owned(), limit))
        .collect()
    }

    type Row = (
        &'static str,
        Encoding,
        Span,
        Option<(u32, usize)>,
        bool,
        bool,
        &'static str,
    );

    const fn span(rva: Option<u32>, file_offset: usize, size: usize) -> Span {
        Span {
            rva,
            file_offset,
            size,
        }
    }

    /// text, encoding, span, (instruction rva, offset) of the one reference,
    /// in_resource, in_overlay, id.
    const GOLDEN: [Row; 8] = [
        (
            ".text",
            Encoding::Ascii,
            span(Some(0x188), 0x188, 5),
            None,
            false,
            false,
            "fbdfb047169ae593",
        ),
        (
            "`.rdata",
            Encoding::Ascii,
            span(Some(0x1af), 0x1af, 7),
            None,
            false,
            false,
            "9159e4c87c23e6bc",
        ),
        (
            "@.rsrc",
            Encoding::Ascii,
            span(Some(0x1d7), 0x1d7, 6),
            None,
            false,
            false,
            "6229678ad8f5ca09",
        ),
        (
            "Section literal text",
            Encoding::Ascii,
            span(Some(0x2010), 0x410, 20),
            Some((0x1000, 0x200)),
            false,
            false,
            "19b814f3ac583f70",
        ),
        (
            "Wide rdata text",
            Encoding::Utf16Le,
            span(Some(0x2040), 0x440, 30),
            Some((0x1007, 0x207)),
            false,
            false,
            "ae8a367bbd098cf5",
        ),
        (
            "Resource payload strings",
            Encoding::Ascii,
            span(Some(0x3058), 0x658, 24),
            None,
            true,
            false,
            "04e13c08c314bcef",
        ),
        (
            "Wide resource",
            Encoding::Utf16Le,
            span(Some(0x3072), 0x672, 26),
            None,
            true,
            false,
            "ab62255dd9384dd1",
        ),
        (
            "Overlay trailer text",
            Encoding::Ascii,
            span(None, 0x802, 20),
            None,
            false,
            true,
            "ac0753431d137411",
        ),
    ];

    fn assert_rows(report: &Report, rows: &[Row]) {
        assert_eq!(report.items.len(), rows.len());
        for (item, &(text, encoding, bytes, reference, in_resource, in_overlay, id)) in
            report.items.iter().zip(rows)
        {
            assert_eq!(item.text, text);
            assert_eq!(item.encoding, encoding, "{text}");
            assert_eq!(item.bytes, vec![bytes], "{text}");
            assert_eq!(item.id.to_string(), id, "{text}");
            assert_eq!(item.flags.in_resource, in_resource, "{text}");
            assert_eq!(item.flags.in_overlay, in_overlay, "{text}");
            match reference {
                None => {
                    assert_eq!(item.references.reference_count, 0, "{text}");
                    assert!(item.references.references.is_empty(), "{text}");
                }
                Some((rva, file_offset)) => {
                    assert_eq!(item.references.reference_count, 1, "{text}");
                    let [found] = item.references.references.as_slice() else {
                        panic!("{text}: one listed reference");
                    };
                    assert_eq!(found.instruction, span(Some(rva), file_offset, 7));
                    assert_eq!(found.function_rva, Some(0x1000));
                    assert_eq!(found.kind, ReferenceKind::Data);
                    assert_eq!(Some(found.target_rva), bytes.rva);
                    assert_eq!(found.target_file_offset, bytes.file_offset);
                }
            }
        }
    }

    #[test]
    fn golden_pe32_plus_is_complete_with_eight_placed_items() {
        let bytes = golden();
        assert_eq!(bytes.len(), 2_071);
        let section = run(&bytes, &Request::default());
        assert_eq!(section.completeness, EngineCompleteness::Complete);
        assert!(section.diagnostics.is_empty(), "{:?}", section.diagnostics);
        assert_eq!(
            budgets(&section),
            expected_budgets((8, 65_536), 2_071, 0, 0)
        );
        let report = section.value.as_ref().expect("complete has a value");
        assert_eq!(
            report.sample_sha256,
            "42861e0d6b9d52abba2c9c0d2e1801eb533b7b7dbb0e659be9594bffa7a63501"
        );
        assert_rows(report, &GOLDEN);
        assert!(report.coverage.omitted_by_limit.is_empty());
        assert_eq!(report.coverage.regions.len(), 7);

        let json = serde_json::to_value(&section).expect("section serializes");
        assert_eq!(json["stage"], 1);
        assert_eq!(json["value_schema"], crate::strings::SCHEMA_VERSION);
        assert_eq!(json["completeness"], "complete");
        assert_eq!(json["value"]["schema"], crate::strings::SCHEMA);
        let value = serde_json::to_vec(report).expect("report serializes");
        assert_eq!(
            &Report::from_json(&value).expect("report reads back"),
            report
        );
    }

    #[test]
    fn item_limit_gives_partial_with_stop_and_skipped_regions() {
        let section = run(&golden(), &Request { max_items: 3 });
        assert_eq!(section.completeness, EngineCompleteness::Partial);
        assert_eq!(codes(&section), ["strings.limit.items"]);
        assert_eq!(
            section.diagnostics[0].message,
            "The 3-item limit stopped the scan at file offset 0x410; 4 of 7 regions were not \
             scanned."
        );
        // Headers and .text in full, then .rdata up to its stop at 0x410.
        assert_eq!(
            budgets(&section),
            expected_budgets((3, 3), 0x200 + 0x200 + 0x10, 4, 1)
        );
        let report = section.value.as_ref().expect("partial has a value");
        assert_rows(report, &GOLDEN[..3]);
        assert_eq!(report.coverage.omitted(Limit::Items), 1);
    }

    #[test]
    fn out_of_range_item_limits_are_clamped() {
        let low = run(&golden(), &Request { max_items: 0 });
        assert_eq!(low.completeness, EngineCompleteness::Partial);
        assert_eq!(low.value.as_ref().map(|report| report.items.len()), Some(1));
        assert_eq!(
            budgets(&low)[0],
            ("items".to_owned(), 1, "items".to_owned(), Some(1))
        );
        let high = run(
            &golden(),
            &Request {
                max_items: usize::MAX,
            },
        );
        assert_eq!(high.completeness, EngineCompleteness::Complete);
        assert_eq!(budgets(&high)[0].3, Some(65_536));
    }

    #[test]
    fn non_pe_input_is_unsupported_without_a_value() {
        let mut bytes = vec![0u8; 64];
        bytes[8..20].copy_from_slice(b"plain buffer");
        let section = run(&bytes, &Request::default());
        assert_eq!(section.completeness, EngineCompleteness::Unsupported);
        assert!(section.value.is_none());
        assert!(section.budget_used.is_empty());
        assert_eq!(codes(&section), ["strings.input.not_pe"]);
        assert!(
            section.diagnostics[0]
                .message
                .starts_with("strings stage 1 requires a PE image")
        );
        let json = serde_json::to_value(&section).expect("section serializes");
        assert!(json["value"].is_null());
        assert_eq!(json["completeness"], "unsupported");
    }

    #[test]
    fn unsupported_input_matches_the_non_pe_section() {
        let mut bytes = vec![0u8; 64];
        bytes[8..20].copy_from_slice(b"plain buffer");
        let snapshot = AnalysisSnapshot::from_bytes(bytes);
        let analyzed = analyze(&snapshot, &Request::default(), Cancellation::NEVER);
        let refused = unsupported_input();
        assert_eq!(refused.completeness, EngineCompleteness::Unsupported);
        assert!(refused.value.is_none());
        assert_eq!(codes(&refused), ["strings.input.not_pe"]);
        assert_eq!(
            refused.diagnostics[0].message,
            "strings stage 1 requires a PE image."
        );
        // Equal except for the parser error the snapshot path appends.
        let mut a = serde_json::to_value(&analyzed).expect("serializes");
        let mut b = serde_json::to_value(&refused).expect("serializes");
        let detail = snapshot.pe.error.as_deref().expect("parser error is known");
        assert_eq!(
            a["diagnostics"][0]["message"],
            format!("strings stage 1 requires a PE image: {detail}")
        );
        a["diagnostics"][0]["message"] = serde_json::Value::Null;
        b["diagnostics"][0]["message"] = serde_json::Value::Null;
        assert_eq!(a, b);
    }

    #[test]
    fn arm64_pe_is_partial_with_placement_only() {
        let mut builder = PeBuilder::pe32_plus();
        builder.machine(0xaa64);
        let text = builder.section(".text", &[0xc0, 0x03, 0x5f, 0xd6], CODE);
        builder.entry(text, 0);
        builder.section(".rdata", b"\0\0\0\0Arm64 rdata literal\0", RDATA);
        let section = run(&builder.build().bytes, &Request::default());
        assert_eq!(section.completeness, EngineCompleteness::Partial);
        assert_eq!(
            codes(&section),
            [
                "strings.references.unsupported_machine",
                "strings.references.note"
            ]
        );
        let report = section.value.as_ref().expect("partial has a value");
        let literal = report
            .items
            .iter()
            .find(|item| item.text == "Arm64 rdata literal")
            .expect("rdata literal is placed");
        assert_eq!(literal.bytes, vec![span(Some(0x2004), 0x404, 19)]);
        assert!(
            report
                .items
                .iter()
                .all(|item| item.references.reference_count == 0)
        );
        assert_eq!(budgets(&section)[6].1, 0, "no reference roots");
    }

    #[test]
    fn cancellation_fails_without_a_value() {
        let bytes = golden();
        let snapshot = AnalysisSnapshot::from_bytes(bytes);
        let always = || true;
        let section = analyze(&snapshot, &Request::default(), Cancellation::new(&always));
        assert_eq!(section.completeness, EngineCompleteness::Failed);
        assert!(section.value.is_none());
        assert_eq!(codes(&section), ["strings.cancelled"]);

        // Cancelling after any number of checkpoints fails or completes.
        let mut completed = false;
        for limit in [1usize, 2, 5, 20, 100, 1_000, 1_000_000] {
            let seen = Cell::new(0usize);
            let check = || {
                seen.set(seen.get() + 1);
                seen.get() > limit
            };
            let section = analyze(&snapshot, &Request::default(), Cancellation::new(&check));
            match section.completeness {
                EngineCompleteness::Failed => assert!(section.value.is_none()),
                EngineCompleteness::Complete => completed = true,
                other => panic!("cancel after {limit} checks gave {other:?}"),
            }
        }
        assert!(completed, "a large checkpoint budget completes");
    }

    #[test]
    fn mutated_golden_inputs_always_give_a_valid_section() {
        const PARTIAL: &[&str] = &[
            "strings.limit.items",
            "strings.limit.text_units",
            "strings.limit.cluster",
            "strings.references.unsupported_machine",
            "strings.references.unmapped_section",
            "strings.references.scan_stopped",
            "strings.references.root_budget",
            "strings.references.code_budget",
            "strings.references.no_entry",
        ];
        let seed = golden();
        let mut seen = [0usize; 4];
        for (case, bytes) in
            crate::test_mutations::byte_mutations(&seed, 400, 0x51e2_7a0c_d3b4_9f15).enumerate()
        {
            let snapshot = AnalysisSnapshot::from_bytes(bytes);
            let request = Request {
                max_items: 1 + case % 12,
            };
            let section = analyze(&snapshot, &request, Cancellation::NEVER);
            let codes = codes(&section);
            let partial = codes.iter().any(|code| PARTIAL.contains(&code.as_str()));
            match section.completeness {
                EngineCompleteness::Unsupported => {
                    seen[0] += 1;
                    assert!(!snapshot.pe.ok, "case {case}");
                    assert!(section.value.is_none(), "case {case}");
                    assert_eq!(codes, ["strings.input.not_pe"], "case {case}");
                }
                EngineCompleteness::Complete | EngineCompleteness::Partial => {
                    let complete = section.completeness == EngineCompleteness::Complete;
                    seen[usize::from(complete) + 1] += 1;
                    assert!(snapshot.pe.ok, "case {case}");
                    assert_eq!(partial, !complete, "case {case}: {codes:?}");
                    let report = section.value.as_ref().expect("value");
                    assert!(report.items.len() <= request.max_items, "case {case}");
                    assert_eq!(report.coverage.kept, count(report.items.len()));
                    let json = serde_json::to_vec(report).expect("report serializes");
                    Report::from_json(&json).expect("report reads back");
                }
                EngineCompleteness::Failed => panic!("case {case}: failed without cancel"),
            }
            serde_json::to_vec(&section).expect("section serializes");
            seen[3] += 1;
        }
        assert_eq!(seen[3], 400);
        assert!(
            seen[0] > 0 && seen[1] > 0,
            "mutations reach unsupported and partial: {seen:?}"
        );
    }

    /// The golden snapshot and its placement, for driving [`summarize`] with
    /// constructed reference-scan and coverage values.
    fn golden_parts() -> (AnalysisSnapshot, Placement) {
        let snapshot = AnalysisSnapshot::from_bytes(golden());
        let placement = {
            let raw = snapshot.file_bytes(0..snapshot.byte_len()).expect("bytes");
            image::place(
                &snapshot,
                raw,
                &Request::DEFAULT.options(),
                Cancellation::NEVER,
            )
            .expect("not cancelled")
        };
        (snapshot, placement)
    }

    fn summarized(snapshot: &AnalysisSnapshot, placement: Placement) -> EngineSection<Report> {
        summarize(snapshot, &Request::DEFAULT, placement)
    }

    fn used(section: &EngineSection<Report>, metric: &str) -> (u64, Option<u64>) {
        let budget = section
            .budget_used
            .iter()
            .find(|budget| budget.metric == metric)
            .unwrap_or_else(|| panic!("no {metric} budget"));
        (budget.used, budget.limit)
    }

    fn text_section(snapshot: &mut AnalysisSnapshot) -> &mut crate::pe::Section {
        snapshot
            .pe
            .sections
            .iter_mut()
            .find(|section| section.name == ".text")
            .expect(".text")
    }

    #[test]
    fn unmodified_golden_parts_summarize_complete() {
        let (snapshot, placement) = golden_parts();
        let section = summarized(&snapshot, placement);
        assert_eq!(section.completeness, EngineCompleteness::Complete);
        assert!(section.diagnostics.is_empty(), "{:?}", section.diagnostics);
    }

    #[test]
    fn every_reference_scan_stop_reason_is_partial_scan_stopped() {
        use DisassemblyStopReason as Stop;
        for reason in [
            Stop::InstructionLimit,
            Stop::DecodeLimit,
            Stop::WorkLimit,
            Stop::UnsupportedBitness,
            Stop::AddressOverflow,
            Stop::InvalidRegion,
        ] {
            let (snapshot, mut placement) = golden_parts();
            placement.reference_scan.diagnostics = Some(DisassemblyDiagnostics {
                complete: false,
                stop_reason: Some(reason),
                ..DisassemblyDiagnostics::default()
            });
            let section = summarized(&snapshot, placement);
            assert_eq!(
                section.completeness,
                EngineCompleteness::Partial,
                "{reason:?}"
            );
            assert_eq!(codes(&section), ["strings.references.scan_stopped"]);
            assert_eq!(
                section.diagnostics[0].message,
                format!("The reference scan stopped ({reason:?}) after 3 instructions.")
            );
        }
        // Diagnostics without a stop reason are not a stop.
        let (snapshot, mut placement) = golden_parts();
        placement.reference_scan.diagnostics = Some(DisassemblyDiagnostics::default());
        let section = summarized(&snapshot, placement);
        assert_eq!(section.completeness, EngineCompleteness::Complete);
    }

    #[test]
    fn root_budget_is_partial_at_exactly_max_roots() {
        let (snapshot, mut placement) = golden_parts();
        placement.reference_scan.admitted_roots = MAX_ROOTS - 1;
        let below = summarized(&snapshot, placement);
        assert_eq!(below.completeness, EngineCompleteness::Complete);
        assert!(below.diagnostics.is_empty(), "{:?}", below.diagnostics);

        let (snapshot, mut placement) = golden_parts();
        placement.reference_scan.admitted_roots = MAX_ROOTS;
        placement.reference_scan.candidate_roots = 600;
        let at = summarized(&snapshot, placement);
        assert_eq!(at.completeness, EngineCompleteness::Partial);
        assert_eq!(codes(&at), ["strings.references.root_budget"]);
        assert_eq!(
            at.diagnostics[0].message,
            "The reference scan admitted its 512-root budget of 600 candidate roots."
        );
        assert_eq!(used(&at, "reference_roots"), (512, Some(512)));
    }

    #[test]
    fn code_without_admitted_roots_is_partial_no_entry() {
        let (snapshot, mut placement) = golden_parts();
        placement.reference_scan.admitted_roots = 0;
        let section = summarized(&snapshot, placement);
        assert_eq!(section.completeness, EngineCompleteness::Partial);
        assert_eq!(codes(&section), ["strings.references.no_entry"]);
    }

    #[test]
    fn executable_bytes_over_the_mapped_code_budget_are_partial_code_budget() {
        let (mut snapshot, placement) = golden_parts();
        let over = u32::try_from(MAX_MAPPED_CODE_BYTES + 1).unwrap();
        text_section(&mut snapshot).raw_size = over;
        let section = summarized(&snapshot, placement);
        assert_eq!(section.completeness, EngineCompleteness::Partial);
        assert_eq!(codes(&section), ["strings.references.code_budget"]);
        assert_eq!(
            section.diagnostics[0].message,
            "Executable sections hold 16777217 bytes, over the 16777216-byte mapped-code \
             budget; references from the rest were not decoded."
        );
        // The only executable section no longer fits, so nothing is mapped.
        assert_eq!(used(&section, "mapped_code_bytes"), (0, Some(16_777_216)));
    }

    #[test]
    fn no_executable_section_is_complete_with_no_code() {
        let (mut snapshot, placement) = golden_parts();
        for section in &mut snapshot.pe.sections {
            section.executable = false;
        }
        let section = summarized(&snapshot, placement);
        assert_eq!(section.completeness, EngineCompleteness::Complete);
        assert_eq!(codes(&section), ["strings.references.no_code"]);
        assert_eq!(used(&section, "mapped_code_bytes").0, 0);
    }

    #[test]
    fn text_unit_omissions_are_partial_limit_text_units() {
        let (snapshot, mut placement) = golden_parts();
        placement.report.coverage.count_limit(Limit::TextUnits, 2);
        let section = summarized(&snapshot, placement);
        assert_eq!(section.completeness, EngineCompleteness::Partial);
        assert_eq!(codes(&section), ["strings.limit.text_units"]);
        assert_eq!(
            section.diagnostics[0].message,
            format!(
                "2 strings were truncated to {} code points; their unit counts are complete.",
                crate::strings::model::MAX_TEXT_UNITS
            )
        );
        assert_eq!(used(&section, "truncated_strings"), (2, None));
    }

    #[test]
    fn cluster_omissions_are_partial_limit_cluster() {
        let (snapshot, mut placement) = golden_parts();
        placement.report.coverage.count_limit(Limit::Cluster, 3);
        let section = summarized(&snapshot, placement);
        assert_eq!(section.completeness, EngineCompleteness::Partial);
        assert_eq!(codes(&section), ["strings.limit.cluster"]);
        assert_eq!(
            section.diagnostics[0].message,
            format!(
                "3 overlap clusters reached the {}-candidate limit and were resolved early; an \
                 overlapping reading may have been dropped.",
                scan::MAX_CLUSTER
            )
        );
        assert_eq!(used(&section, "overlap_cluster_early"), (3, None));
    }

    #[test]
    fn pe_without_an_entry_point_is_partial_no_entry() {
        let mut builder = PeBuilder::pe32_plus();
        builder.section(".text", &[0xc3], CODE);
        builder.section(".rdata", b"\0\0\0\0Entryless rdata text\0", RDATA);
        let bytes = builder.build().bytes;
        let snapshot = AnalysisSnapshot::from_bytes(bytes.clone());
        assert_eq!(snapshot.pe.entry_rva, 0);
        let section = run(&bytes, &Request::default());
        assert_eq!(section.completeness, EngineCompleteness::Partial);
        assert_eq!(
            codes(&section),
            ["strings.references.no_entry", "strings.references.note"]
        );
        assert_eq!(used(&section, "reference_roots"), (0, Some(512)));
        assert_eq!(used(&section, "mapped_code_bytes"), (512, Some(16_777_216)));
        let report = section.value.as_ref().expect("partial has a value");
        assert!(
            report
                .items
                .iter()
                .any(|item| item.text == "Entryless rdata text")
        );
    }

    /// The reviewer's reproduction: the golden PE with ImageBase
    /// 0xFFFFFFFFFFFFE000, `.text` = `ret`, and `.rdata` executable. `.text`
    /// maps at 0xFFFFFFFFFFFFF000, but 0xFFFFFFFFFFFFE000 + 0x2000 overflows,
    /// so the reference scan leaves `.rdata` out with only a warning.
    #[test]
    fn executable_section_past_the_address_space_is_partial_unmapped_section() {
        let bytes = golden_with(
            Some(0xFFFF_FFFF_FFFF_E000),
            &[0xc3],
            RDATA | SCN_CNT_CODE | SCN_MEM_EXECUTE,
        );
        let section = run(&bytes, &Request::default());
        assert_eq!(section.completeness, EngineCompleteness::Partial);
        let codes = codes(&section);
        assert_eq!(codes[0], "strings.references.unmapped_section", "{codes:?}");
        assert!(
            codes[1..]
                .iter()
                .all(|code| code == "strings.references.note"),
            "{codes:?}"
        );
        assert_eq!(
            section.diagnostics[0].message,
            "1 executable sections (first '.rdata' at RVA 0x2000) were not mapped for the \
             reference scan: image base 0xffffffffffffe000 plus the section address overflows \
             u64; references from them were not decoded."
        );
        // Only `.text` (512 raw bytes) is mapped, not both executable sections.
        assert_eq!(used(&section, "mapped_code_bytes"), (512, Some(16_777_216)));
        assert_eq!(used(&section, "reference_roots").0, 1);
    }

    /// When the preferred section itself overflows, the scan maps nothing.
    #[test]
    fn preferred_section_past_the_address_space_maps_nothing() {
        let bytes = golden_with(Some(0xFFFF_FFFF_FFFF_F000), &[0xc3], RDATA);
        let section = run(&bytes, &Request::default());
        assert_eq!(section.completeness, EngineCompleteness::Partial);
        let codes = codes(&section);
        assert_eq!(
            codes[..2],
            [
                "strings.references.unmapped_section",
                "strings.references.no_entry"
            ],
            "{codes:?}"
        );
        assert_eq!(used(&section, "mapped_code_bytes"), (0, Some(16_777_216)));
    }
}
