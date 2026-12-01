//! YARA rules generated from selected native code, with every pattern linked
//! to its span and instructions (suite plan T11 §4.4, package T11-P4).
//!
//! [`generate`] takes a [`Selection`] of x86 or x64 PE code (a function from
//! `disassemble_function`, or an RVA range decoded linearly), re-decodes each
//! instruction from the pinned file bytes with iced-x86, and finds operand
//! bytes through `Decoder::get_constant_offsets`. Bytes that change when the
//! same code is linked at another address become `??` wildcards:
//!
//! - near and far branch displacements (`rel8`, `rel32`) and pointers;
//! - RIP- and EIP-relative displacements;
//! - any immediate or displacement that a base relocation slot overlaps, and
//!   any other byte a slot covers;
//! - 4- and 8-byte immediates and displacements whose value, zero- or
//!   sign-extended, lies in the image's virtual-address range;
//! - 4-byte displacements of an indexed memory operand whose value is an RVA
//!   inside a section, the image-relative form MSVC x64 emits for tables
//!   (`mov eax, [rdx + rcx*4 + table_rva]` after `lea rdx, [__ImageBase]`).
//!
//! When the relocation scan stopped at its cap, the relocation list is
//! incomplete. The image-range rule above already covers every immediate and
//! displacement in that case, and a warning says the list was cut. Opcodes,
//! ModRM and SIB bytes, and small immediates stay literal.
//!
//! Each contiguous run of instructions is cut at instruction boundaries into
//! chunks of at most [`YaraGenOptions::max_pattern_bytes`]. Leading and
//! trailing wildcards are trimmed, and a chunk is kept only when it still has
//! [`MIN_PATTERN_BYTES`] bytes of which [`MIN_FIXED_BYTES`] are literal. At
//! most [`MAX_PATTERNS`] patterns (code plus `ascii wide` text from
//! [`YaraGenInputs::text_patterns`]) make one rule, whose condition is
//! `all of them`.
//!
//! The rule text carries the sample SHA-256, the generator name
//! [`GENERATOR`], the author, the selection, and the goodware-validation
//! label as meta, plus one sanitized block comment per pattern listing its
//! RVA and instruction text. Rule names and tags must pass
//! `project::is_identifier` and must not be YARA keywords.
//!
//! With the `yara-rules` feature, [`validate_against_sample`] compiles the
//! rule through `AnalysisSnapshot::yara_rules` and checks that it hits the
//! sample at every selected span. Goodware scanning is T11-M4. The module
//! does no I/O, and hostile code bytes produce errors or warnings, never a
//! panic.

use crate::analysis::{AnalysisError, AnalysisSnapshot};
use crate::cancellation::{Cancellation, Cancelled};
use crate::pe::metadata::{self, Span};
use crate::project::is_identifier;
use iced_x86::{
    ConstantOffsets, Decoder, DecoderError, DecoderOptions, Formatter, Instruction, IntelFormatter,
    OpKind, Register,
};
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use std::ops::Range;

/// The `generator` meta value.
pub const GENERATOR: &str = "aletheia-yara-gen/1";
/// Patterns per rule, code and text together.
pub const MAX_PATTERNS: usize = 16;
/// Shortest code pattern after edge trimming, in bytes.
pub const MIN_PATTERN_BYTES: usize = 12;
/// Longest code pattern a budget may request, in bytes.
pub const MAX_PATTERN_BYTES: usize = 256;
/// Literal (non-wildcard) bytes each code pattern needs.
pub const MIN_FIXED_BYTES: usize = 8;
/// Instructions one selection may decode.
pub const MAX_INSTRUCTIONS: u32 = 512;
/// Bytes a [`Selection::Range`] may cover.
pub const MAX_RANGE_BYTES: u32 = (MAX_PATTERNS * MAX_PATTERN_BYTES) as u32;
/// Relocation slots [`YaraGenInputs`] may carry (the metadata scan's cap).
pub const MAX_RELOCATIONS: usize = 8192;
/// Longest rule name or tag, in bytes.
pub const MAX_IDENTIFIER_BYTES: usize = 128;
/// Tags one rule may carry.
pub const MAX_TAGS: usize = 8;
/// Longest author display name, in bytes.
pub const MAX_AUTHOR_BYTES: usize = 256;
/// Shortest and longest `ascii wide` text pattern, in bytes.
pub const MIN_TEXT_BYTES: usize = 4;
pub const MAX_TEXT_BYTES: usize = 256;
/// Characters of instruction text kept in a pattern comment.
const MAX_COMMENT_CHARS: usize = 96;
const MAX_WARNINGS: usize = 32;
/// Disassembly warnings copied into the rule's warnings.
const MAX_VIEW_WARNINGS: usize = 8;
/// The metadata warning prefix that marks a cut relocation scan.
const RELOCATION_CAP_WARNING: &str = "Base relocation scan stopped at ";
/// Section RVA ranges [`YaraGenInputs`] may carry (the PE section limit).
pub const MAX_SECTIONS: usize = 96;

/// Words YARA and YARA-X reserve; a rule name or tag may not be one of them
/// in any letter case.
const KEYWORDS: &[&str] = &[
    "all",
    "and",
    "any",
    "ascii",
    "at",
    "base64",
    "base64wide",
    "condition",
    "contains",
    "defined",
    "endswith",
    "entrypoint",
    "false",
    "filesize",
    "for",
    "fullword",
    "global",
    "icontains",
    "iendswith",
    "iequals",
    "import",
    "in",
    "include",
    "int16",
    "int16be",
    "int32",
    "int32be",
    "int8",
    "int8be",
    "istartswith",
    "matches",
    "meta",
    "nocase",
    "none",
    "not",
    "of",
    "or",
    "private",
    "rule",
    "startswith",
    "strings",
    "them",
    "true",
    "uint16",
    "uint16be",
    "uint32",
    "uint32be",
    "uint8",
    "uint8be",
    "wide",
    "with",
    "xor",
];

/// The code a rule is generated from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Selection {
    /// The function traversal `disassemble_function` reports from
    /// `entry_rva` (callees excluded), at most `max_instructions`
    /// (1..=[`MAX_INSTRUCTIONS`]).
    Function {
        entry_rva: u32,
        max_instructions: u32,
    },
    /// `len` bytes (1..=[`MAX_RANGE_BYTES`]) of file-backed executable code
    /// from `rva`, decoded linearly. The range must lie in one section.
    Range { rva: u32, len: u32 },
}

impl Selection {
    fn rva(self) -> u32 {
        match self {
            Self::Function { entry_rva, .. } => entry_rva,
            Self::Range { rva, .. } => rva,
        }
    }

    fn describe(self) -> String {
        match self {
            Self::Function { entry_rva, .. } => format!("function rva=0x{entry_rva:x}"),
            Self::Range { rva, len } => format!("range rva=0x{rva:x} len=0x{len:x}"),
        }
    }
}

/// One base-relocation slot: `width` bytes at `rva` that the loader rewrites.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RelocatedSlot {
    pub rva: u32,
    /// 1..=8.
    pub width: u8,
}

/// An `ascii wide` text pattern, such as a referenced IOC string.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextPattern {
    /// [`MIN_TEXT_BYTES`]..=[`MAX_TEXT_BYTES`] printable ASCII bytes.
    pub value: String,
    /// Where the value lies in the sample, when known; validation then
    /// requires a hit there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub span: Option<Span>,
}

/// Evidence beside the snapshot. [`YaraGenInputs::from_metadata`] builds it
/// from a `pe_metadata` report; tests supply it directly.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct YaraGenInputs {
    /// At most [`MAX_RELOCATIONS`], in any order.
    pub relocations: Vec<RelocatedSlot>,
    /// The relocation scan stopped at its cap, so `relocations` is partial.
    pub relocations_capped: bool,
    /// The image's virtual addresses, `image_base..image_base + SizeOfImage`.
    pub image: Range<u64>,
    /// Section RVA ranges, at most [`MAX_SECTIONS`], for the image-relative
    /// rule.
    pub sections: Vec<Range<u32>>,
    /// Added after the code patterns, as `$text_<n>`.
    pub text_patterns: Vec<TextPattern>,
}

impl YaraGenInputs {
    /// Relocation slots and the image range of `snapshot`, from its
    /// `pe_metadata` report. Slot widths follow the relocation type: 4 for
    /// `HIGHLOW`, 8 for `DIR64`, 2 for `HIGH`, `LOW`, and `HIGHADJ`, and 1
    /// for any other type.
    pub fn from_metadata(snapshot: &AnalysisSnapshot, report: &metadata::Report) -> Self {
        let relocations = report
            .relocations
            .iter()
            .take(MAX_RELOCATIONS)
            .map(|relocation| RelocatedSlot {
                rva: relocation.target_rva,
                width: match relocation.type_id {
                    3 => 4,
                    10 => 8,
                    1 | 2 | 4 => 2,
                    _ => 1,
                },
            })
            .collect();
        let relocations_capped = report.relocations.len() > MAX_RELOCATIONS
            || report
                .warnings
                .iter()
                .any(|warning| warning.starts_with(RELOCATION_CAP_WARNING));
        let base = snapshot.pe.image_base;
        let sections = snapshot
            .pe
            .sections
            .iter()
            .take(MAX_SECTIONS)
            .map(|section| {
                let size = section.vsize.max(section.raw_size);
                section.vaddr..section.vaddr.saturating_add(size)
            })
            .collect();
        Self {
            relocations,
            relocations_capped,
            image: base..base.saturating_add(u64::from(snapshot.pe.size_of_image)),
            sections,
            text_patterns: Vec::new(),
        }
    }
}

/// Whether goodware validation ran, as the rule's meta states it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GoodwareValidation {
    /// Not run yet (`goodware_validation = "pending"`).
    #[default]
    Pending,
    /// The analyst chose to skip it (`goodware_validation = "skipped"`).
    Skipped,
}

impl GoodwareValidation {
    fn label(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Skipped => "skipped",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct YaraGenOptions {
    /// Defaults to `aletheia_<first 16 SHA-256 digits>_<selection RVA>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_name: Option<String>,
    /// The actor's display name, at most [`MAX_AUTHOR_BYTES`].
    pub author: String,
    /// At most [`MAX_TAGS`] identifiers.
    pub tags: Vec<String>,
    /// 1..=[`MAX_PATTERNS`], code and text together.
    pub max_patterns: usize,
    /// [`MIN_PATTERN_BYTES`]..=[`MAX_PATTERN_BYTES`].
    pub max_pattern_bytes: usize,
    pub goodware: GoodwareValidation,
}

impl Default for YaraGenOptions {
    fn default() -> Self {
        Self {
            rule_name: None,
            author: String::new(),
            tags: Vec::new(),
            max_patterns: MAX_PATTERNS,
            max_pattern_bytes: MAX_PATTERN_BYTES,
            goodware: GoodwareValidation::Pending,
        }
    }
}

/// One instruction a pattern covers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstructionSource {
    pub rva: u32,
    pub size: u8,
    /// Intel syntax, as written (sanitized) in the rule comment.
    pub text: String,
}

/// A code pattern and the bytes and instructions behind it. Lists from two
/// samples compare by `hex`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatternSource {
    /// `$code_<n>`.
    pub identifier: String,
    /// Uppercase byte pairs and `??`, separated by spaces.
    pub hex: String,
    /// The trimmed pattern's exact bytes in the sample.
    pub span: Span,
    pub fixed_bytes: usize,
    pub wildcard_bytes: usize,
    /// Every instruction that overlaps `span`.
    pub instructions: Vec<InstructionSource>,
}

/// A text pattern as emitted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StringSource {
    /// `$text_<n>`.
    pub identifier: String,
    pub value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub span: Option<Span>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneratedRule {
    pub name: String,
    pub text: String,
    pub patterns: Vec<PatternSource>,
    pub strings: Vec<StringSource>,
    pub warnings: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Cancelled(#[from] Cancelled),
    #[error(transparent)]
    Analysis(#[from] AnalysisError),
    #[error("{field} is {value}; the allowed range is {minimum}..={maximum}")]
    Budget {
        field: &'static str,
        value: usize,
        minimum: usize,
        maximum: usize,
    },
    #[error("YARA generation supports x86 and x64 PE code, found machine {0:#06x}")]
    UnsupportedMachine(u16),
    #[error("RVA {rva:#x} + {len:#x} is not file-backed executable code in one section")]
    NotFileBacked { rva: u32, len: u32 },
    #[error("the bytes at RVA {0:#x} do not decode to an instruction")]
    InvalidInstruction(u32),
    #[error("`{0}` is not a usable YARA identifier")]
    InvalidIdentifier(String),
    #[error("text pattern {0} must be {MIN_TEXT_BYTES}..={MAX_TEXT_BYTES} printable ASCII bytes")]
    InvalidText(usize),
    #[error(
        "the selection has no pattern of at least {MIN_PATTERN_BYTES} bytes with {MIN_FIXED_BYTES} literal bytes"
    )]
    NoPatterns,
}

/// Generates one rule from `selection` of `snapshot`.
pub fn generate(
    snapshot: &AnalysisSnapshot,
    selection: Selection,
    inputs: &YaraGenInputs,
    options: &YaraGenOptions,
    cancel: Cancellation<'_>,
) -> Result<GeneratedRule, Error> {
    cancel.check()?;
    check_selection(selection)?;
    check_inputs(inputs, options)?;
    let name = check_names(options)?;
    if !snapshot.pe.ok {
        return Err(AnalysisError::InvalidPe(
            snapshot
                .pe
                .error
                .clone()
                .unwrap_or_else(|| "invalid PE".into()),
        )
        .into());
    }
    let bitness = match snapshot.pe.machine {
        0x014c => 32,
        0x8664 => 64,
        machine => return Err(Error::UnsupportedMachine(machine)),
    };
    let sha256 = snapshot.sha256(cancel)?.to_owned();
    let name = name.unwrap_or_else(|| default_name(&sha256, selection.rva()));
    let masker = Masker::new(snapshot.pe.image_base, bitness, inputs);
    let mut warnings = Warnings::default();
    if inputs.relocations_capped {
        warnings.push(
            "The relocation scan stopped at its cap; immediates and displacements \
             outside the listed slots are wildcarded only when their value lies in the image."
                .into(),
        );
    }
    let runs = match selection {
        Selection::Function {
            entry_rva,
            max_instructions,
        } => function_runs(
            snapshot,
            &masker,
            entry_rva,
            max_instructions,
            &mut warnings,
            cancel,
        )?,
        Selection::Range { rva, len } => {
            let offset =
                code_offset(snapshot, rva, len).ok_or(Error::NotFileBacked { rva, len })?;
            let bytes = snapshot
                .file_bytes(offset..offset + len as usize)
                .ok_or(Error::NotFileBacked { rva, len })?;
            let run = decode_linear(
                &masker,
                bytes,
                rva,
                offset,
                MAX_INSTRUCTIONS as usize,
                &mut warnings,
                cancel,
            )?;
            vec![run]
        }
    };
    assemble(
        &name, &sha256, selection, &runs, inputs, options, warnings, cancel,
    )
}

/// One selected span as the scan of the sample saw it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpanStatus {
    /// The pattern matched exactly at its span.
    Hit,
    /// The scan reported every match of the rule and none was at the span.
    Missed,
    /// The span was not among the reported matches, but the scan's reporting
    /// caps dropped some, so the result is unknown.
    NotReported,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpanCheck {
    pub identifier: String,
    /// `None` for a text pattern with no known span; it passes on any match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub span: Option<Span>,
    pub status: SpanStatus,
}

/// The outcome of [`validate_against_sample`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SampleValidation {
    pub rule_matched: bool,
    pub checks: Vec<SpanCheck>,
    /// The YARA-X scan's warnings.
    pub warnings: Vec<String>,
}

impl SampleValidation {
    /// The rule compiled, matched, and hit every selected span.
    pub fn passed(&self) -> bool {
        self.rule_matched
            && self
                .checks
                .iter()
                .all(|check| check.status == SpanStatus::Hit)
    }
}

/// Compiles `rule` with YARA-X, scans `snapshot` (which must be the sample
/// the rule came from), and checks each pattern's span. A compile error is
/// returned as `triage::yara::Error::Compile`.
#[cfg(feature = "yara-rules")]
pub fn validate_against_sample(
    snapshot: &AnalysisSnapshot,
    rule: &GeneratedRule,
    cancel: Cancellation<'_>,
) -> Result<SampleValidation, crate::triage::yara::Error> {
    let report = snapshot.yara_rules(&rule.text, cancel)?;
    let hit = report.rules.iter().find(|hit| hit.identifier == rule.name);
    // Reporting caps can drop matches; a span absent from a cut list is
    // unknown rather than missed.
    let capped = hit.is_some_and(|hit| hit.matches.len() < hit.pattern_match_count);
    let status = |identifier: &str, spans: &[Span]| {
        let Some(hit) = hit else {
            return SpanStatus::Missed;
        };
        let found = hit.matches.iter().any(|matched| {
            same_identifier(&matched.pattern, identifier)
                && (spans.is_empty()
                    || spans.iter().any(|span| {
                        matched.span.file_offset == span.file_offset
                            && matched.span.size == span.size
                    }))
        });
        if found {
            SpanStatus::Hit
        } else if capped {
            SpanStatus::NotReported
        } else {
            SpanStatus::Missed
        }
    };
    let mut checks = Vec::with_capacity(rule.patterns.len() + rule.strings.len());
    for pattern in &rule.patterns {
        cancel.check()?;
        checks.push(SpanCheck {
            identifier: pattern.identifier.clone(),
            span: Some(pattern.span),
            status: status(&pattern.identifier, &[pattern.span]),
        });
    }
    for string in &rule.strings {
        cancel.check()?;
        // `ascii wide`: the value matches at its span in either form.
        let spans: Vec<Span> = string
            .span
            .map(|span| {
                [1, 2]
                    .map(|width| Span {
                        size: string.value.len() * width,
                        ..span
                    })
                    .to_vec()
            })
            .unwrap_or_default();
        checks.push(SpanCheck {
            identifier: string.identifier.clone(),
            span: string.span,
            status: status(&string.identifier, &spans),
        });
    }
    Ok(SampleValidation {
        rule_matched: hit.is_some(),
        checks,
        warnings: report.warnings,
    })
}

#[cfg(feature = "yara-rules")]
fn same_identifier(reported: &str, identifier: &str) -> bool {
    reported.trim_start_matches('$') == identifier.trim_start_matches('$')
}

fn budget(field: &'static str, value: usize, minimum: usize, maximum: usize) -> Result<(), Error> {
    if (minimum..=maximum).contains(&value) {
        Ok(())
    } else {
        Err(Error::Budget {
            field,
            value,
            minimum,
            maximum,
        })
    }
}

fn check_selection(selection: Selection) -> Result<(), Error> {
    match selection {
        Selection::Function {
            max_instructions, ..
        } => budget(
            "max_instructions",
            max_instructions as usize,
            1,
            MAX_INSTRUCTIONS as usize,
        ),
        Selection::Range { len, .. } => {
            budget("range len", len as usize, 1, MAX_RANGE_BYTES as usize)
        }
    }
}

fn check_inputs(inputs: &YaraGenInputs, options: &YaraGenOptions) -> Result<(), Error> {
    budget("max_patterns", options.max_patterns, 1, MAX_PATTERNS)?;
    budget(
        "max_pattern_bytes",
        options.max_pattern_bytes,
        MIN_PATTERN_BYTES,
        MAX_PATTERN_BYTES,
    )?;
    budget("tags", options.tags.len(), 0, MAX_TAGS)?;
    budget("author bytes", options.author.len(), 0, MAX_AUTHOR_BYTES)?;
    budget("relocations", inputs.relocations.len(), 0, MAX_RELOCATIONS)?;
    budget("sections", inputs.sections.len(), 0, MAX_SECTIONS)?;
    for slot in &inputs.relocations {
        budget("relocation width", usize::from(slot.width), 1, 8)?;
    }
    budget(
        "text_patterns",
        inputs.text_patterns.len(),
        0,
        options.max_patterns - 1,
    )?;
    for (index, text) in inputs.text_patterns.iter().enumerate() {
        let bytes = text.value.as_bytes();
        if !(MIN_TEXT_BYTES..=MAX_TEXT_BYTES).contains(&bytes.len())
            || !bytes.iter().all(|byte| (0x20..=0x7e).contains(byte))
        {
            return Err(Error::InvalidText(index));
        }
    }
    Ok(())
}

/// A name or tag YARA accepts as an identifier and does not reserve.
pub fn is_rule_identifier(name: &str) -> bool {
    is_identifier(name, MAX_IDENTIFIER_BYTES)
        && !KEYWORDS
            .iter()
            .any(|keyword| keyword.eq_ignore_ascii_case(name))
}

/// Checks the rule name and tags; returns the explicit name, if any.
fn check_names(options: &YaraGenOptions) -> Result<Option<String>, Error> {
    for tag in &options.tags {
        if !is_rule_identifier(tag) {
            return Err(Error::InvalidIdentifier(tag.clone()));
        }
    }
    match &options.rule_name {
        Some(name) if !is_rule_identifier(name) => Err(Error::InvalidIdentifier(name.clone())),
        name => Ok(name.clone()),
    }
}

fn default_name(sha256: &str, rva: u32) -> String {
    let prefix = sha256.get(..16).unwrap_or(sha256);
    format!("aletheia_{prefix}_{rva:x}")
}

#[derive(Default)]
struct Warnings {
    items: Vec<String>,
    dropped: usize,
}

impl Warnings {
    fn push(&mut self, warning: String) {
        if self.items.len() < MAX_WARNINGS {
            self.items.push(warning);
        } else {
            self.dropped += 1;
        }
    }

    fn finish(mut self) -> Vec<String> {
        if self.dropped > 0 {
            let dropped = self.dropped;
            self.items
                .push(format!("{dropped} more warnings were dropped."));
        }
        self.items
    }
}

/// The file offset of `len` bytes of executable, file-backed code at `rva`
/// in one section.
fn code_offset(snapshot: &AnalysisSnapshot, rva: u32, len: u32) -> Option<usize> {
    let section = snapshot
        .pe
        .sections
        .iter()
        .find(|section| section.executable && section.contains_rva(rva))?;
    let start = rva - section.vaddr;
    let end = start.checked_add(len)?;
    if end > section.raw_size {
        return None;
    }
    let offset = (section.raw_ptr as usize).checked_add(start as usize)?;
    snapshot.file_bytes(offset..offset.checked_add(len as usize)?)?;
    Some(offset)
}

/// One decoded instruction and which of its bytes become wildcards.
#[derive(Debug, Clone)]
struct Decoded {
    rva: u32,
    file_offset: usize,
    bytes: Vec<u8>,
    wildcard: Vec<bool>,
    text: String,
}

/// Applies the wildcard rules to decoded instructions.
struct Masker {
    image_base: u64,
    bitness: u32,
    image: Range<u64>,
    sections: Vec<Range<u32>>,
    /// Sorted `[start, end)` RVA ranges of relocated slots.
    slots: Vec<(u64, u64)>,
}

impl Masker {
    fn new(image_base: u64, bitness: u32, inputs: &YaraGenInputs) -> Self {
        let mut slots: Vec<_> = inputs
            .relocations
            .iter()
            .map(|slot| {
                let start = u64::from(slot.rva);
                (start, start + u64::from(slot.width))
            })
            .collect();
        slots.sort_unstable();
        Self {
            image_base,
            bitness,
            image: inputs.image.clone(),
            sections: inputs.sections.clone(),
            slots,
        }
    }

    /// Relocated slots that overlap RVAs `[start, end)`.
    fn slots_over(&self, start: u64, end: u64) -> impl Iterator<Item = (u64, u64)> + '_ {
        // Slots are at most 8 bytes wide, so earlier starts cannot reach.
        let first = self.slots.partition_point(|&(slot, _)| slot + 8 <= start);
        self.slots[first..]
            .iter()
            .copied()
            .take_while(move |&(slot, _)| slot < end)
            .filter(move |&(_, slot_end)| slot_end > start)
    }

    /// The image-relative rule for an indexed memory operand's displacement.
    fn section_rva(&self, field: &[u8]) -> bool {
        let [a, b, c, d] = *field else {
            return false;
        };
        let value = u32::from_le_bytes([a, b, c, d]);
        self.sections.iter().any(|section| section.contains(&value))
    }

    fn in_image(&self, value: u64) -> bool {
        self.image.contains(&value)
    }

    /// The image-range rule for a 4- or 8-byte field.
    fn absolute_in_image(&self, field: &[u8]) -> bool {
        match *field {
            [a, b, c, d] => {
                let value = u32::from_le_bytes([a, b, c, d]);
                self.in_image(u64::from(value)) || self.in_image(i64::from(value as i32) as u64)
            }
            [a, b, c, d, e, f, g, h] => self.in_image(u64::from_le_bytes([a, b, c, d, e, f, g, h])),
            _ => false,
        }
    }

    fn mask(
        &self,
        instruction: &Instruction,
        offsets: &ConstantOffsets,
        bytes: &[u8],
        rva: u32,
    ) -> Vec<bool> {
        let mut wildcard = vec![false; bytes.len()];
        let start = u64::from(rva);
        let mut branch = false;
        let mut far = false;
        for operand in 0..instruction.op_count() {
            match instruction.op_kind(operand) {
                OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
                    branch = true;
                }
                OpKind::FarBranch16 | OpKind::FarBranch32 => far = true,
                _ => {}
            }
        }
        let indexed = instruction.memory_index() != Register::None;
        // (offset, size, always masked, an indexed displacement)
        let mut fields = Vec::with_capacity(3);
        if offsets.has_displacement() {
            fields.push((
                offsets.displacement_offset(),
                offsets.displacement_size(),
                instruction.is_ip_rel_memory_operand(),
                indexed,
            ));
        }
        if offsets.has_immediate() {
            fields.push((
                offsets.immediate_offset(),
                offsets.immediate_size(),
                branch || far,
                false,
            ));
        }
        if offsets.has_immediate2() {
            fields.push((
                offsets.immediate_offset2(),
                offsets.immediate_size2(),
                far,
                false,
            ));
        }
        for (offset, size, always, indexed) in fields {
            let Some(end) = offset.checked_add(size).filter(|&end| end <= bytes.len()) else {
                continue;
            };
            let field = &bytes[offset..end];
            let relocated = self
                .slots_over(start + offset as u64, start + end as u64)
                .next()
                .is_some();
            if always
                || relocated
                || self.absolute_in_image(field)
                || (indexed && self.section_rva(field))
            {
                wildcard[offset..end].fill(true);
            }
        }
        // Any other byte a relocation slot covers.
        let end = start + bytes.len() as u64;
        for (slot, slot_end) in self.slots_over(start, end) {
            let from = (slot.max(start) - start) as usize;
            let to = (slot_end.min(end) - start) as usize;
            wildcard[from..to].fill(true);
        }
        wildcard
    }
}

/// Decodes `bytes` at `rva` (file offset `file_offset`) instruction by
/// instruction, at most `limit` of them. An instruction cut by the end of
/// `bytes` ends the run with a warning; an undecodable one is an error.
fn decode_linear(
    masker: &Masker,
    bytes: &[u8],
    rva: u32,
    file_offset: usize,
    limit: usize,
    warnings: &mut Warnings,
    cancel: Cancellation<'_>,
) -> Result<Vec<Decoded>, Error> {
    let address = masker
        .image_base
        .checked_add(u64::from(rva))
        .ok_or(AnalysisError::AddressOverflow)?;
    let mut decoder = Decoder::with_ip(masker.bitness, bytes, address, DecoderOptions::NONE);
    let mut formatter = IntelFormatter::new();
    formatter.options_mut().set_hex_prefix("0x");
    formatter.options_mut().set_hex_suffix("");
    formatter.options_mut().set_uppercase_hex(false);
    formatter.options_mut().set_branch_leading_zeros(false);
    let mut decoded = Vec::new();
    let mut instruction = Instruction::default();
    while decoder.can_decode() {
        cancel.check()?;
        let position = decoder.position();
        let here = rva.wrapping_add(position as u32);
        if decoded.len() == limit {
            warnings.push(format!(
                "Decoding stopped at {limit} instructions, at RVA 0x{here:x}."
            ));
            break;
        }
        decoder.decode_out(&mut instruction);
        match decoder.last_error() {
            DecoderError::None => {}
            DecoderError::NoMoreBytes => {
                warnings.push(format!(
                    "The instruction at RVA 0x{here:x} runs past the selection and was left out."
                ));
                break;
            }
            _ => return Err(Error::InvalidInstruction(here)),
        }
        let offsets = decoder.get_constant_offsets(&instruction);
        let code = &bytes[position..position + instruction.len()];
        let wildcard = masker.mask(&instruction, &offsets, code, here);
        let mut text = String::new();
        formatter.format(&instruction, &mut text);
        decoded.push(Decoded {
            rva: here,
            file_offset: file_offset + position,
            bytes: code.to_vec(),
            wildcard,
            text,
        });
    }
    Ok(decoded)
}

/// Contiguous instruction runs of the function traversal at `entry_rva`.
fn function_runs(
    snapshot: &AnalysisSnapshot,
    masker: &Masker,
    entry_rva: u32,
    max_instructions: u32,
    warnings: &mut Warnings,
    cancel: Cancellation<'_>,
) -> Result<Vec<Vec<Decoded>>, Error> {
    if !snapshot.has_file_backed_code_at(entry_rva) {
        return Err(Error::NotFileBacked {
            rva: entry_rva,
            len: 1,
        });
    }
    let address = snapshot
        .pe
        .image_base
        .checked_add(u64::from(entry_rva))
        .ok_or(AnalysisError::AddressOverflow)?;
    let view = snapshot.disassemble_cancellable(address, max_instructions, false, cancel)?;
    for warning in view.warnings.iter().take(MAX_VIEW_WARNINGS) {
        warnings.push(format!("Disassembly: {warning}"));
    }
    if view.instructions.len() >= max_instructions as usize {
        warnings.push(format!(
            "The function traversal stopped at {max_instructions} instructions; the function may continue."
        ));
    }
    let mut spans: Vec<(u64, u64)> = view
        .instructions
        .iter()
        .take(MAX_INSTRUCTIONS as usize)
        .map(|instruction| {
            (
                instruction.address,
                instruction
                    .address
                    .saturating_add(u64::from(instruction.size)),
            )
        })
        .collect();
    spans.sort_unstable();
    spans.dedup();
    // Merge touching instructions into runs; skip any that overlap a run.
    let mut runs: Vec<(u64, u64)> = Vec::new();
    let mut overlapping = 0usize;
    for (start, end) in spans {
        match runs.last_mut() {
            Some(run) if start == run.1 => run.1 = end,
            Some(run) if start < run.1 => overlapping += 1,
            _ => runs.push((start, end)),
        }
    }
    if overlapping > 0 {
        warnings.push(format!(
            "{overlapping} instructions overlap others and were left out."
        ));
    }
    let image_base = snapshot.pe.image_base;
    let mut decoded_runs = Vec::with_capacity(runs.len());
    let mut remaining = MAX_INSTRUCTIONS as usize;
    for (start, end) in runs {
        cancel.check()?;
        let rva = start
            .checked_sub(image_base)
            .and_then(|rva| u32::try_from(rva).ok());
        let len = u32::try_from(end - start).ok();
        let (Some(rva), Some(len)) = (rva, len) else {
            warnings.push(format!(
                "Instructions at VA 0x{start:x} are outside the image."
            ));
            continue;
        };
        let Some(offset) = code_offset(snapshot, rva, len) else {
            warnings.push(format!(
                "Instructions at RVA 0x{rva:x} are not file-backed code and were left out."
            ));
            continue;
        };
        let Some(bytes) = snapshot.file_bytes(offset..offset + len as usize) else {
            continue;
        };
        let run = decode_linear(masker, bytes, rva, offset, remaining, warnings, cancel)?;
        remaining -= run.len();
        decoded_runs.push(run);
        if remaining == 0 {
            break;
        }
    }
    Ok(decoded_runs)
}

/// Cuts a run into chunks at instruction boundaries, of near-equal size and
/// at most `max_bytes` each (a single longer instruction forms its own).
fn chunks(run: &[Decoded], max_bytes: usize) -> Vec<&[Decoded]> {
    let total: usize = run.iter().map(|instruction| instruction.bytes.len()).sum();
    if total == 0 {
        return Vec::new();
    }
    let count = total.div_ceil(max_bytes);
    let target = total.div_ceil(count);
    let mut chunks = Vec::with_capacity(count + 1);
    let mut start = 0;
    let mut size = 0;
    for (index, instruction) in run.iter().enumerate() {
        let len = instruction.bytes.len();
        if index > start && (size + len > max_bytes || size >= target) {
            chunks.push(&run[start..index]);
            start = index;
            size = 0;
        }
        size += len;
    }
    chunks.push(&run[start..]);
    chunks
}

/// A trimmed code pattern before it gets an identifier.
struct Candidate {
    hex: String,
    span: Span,
    fixed_bytes: usize,
    wildcard_bytes: usize,
    instructions: Vec<InstructionSource>,
    comments: Vec<String>,
}

fn candidate(chunk: &[Decoded], max_bytes: usize) -> Option<Candidate> {
    let first = chunk.first()?;
    let mut bytes = Vec::new();
    let mut wildcard = Vec::new();
    for instruction in chunk {
        bytes.extend_from_slice(&instruction.bytes);
        wildcard.extend_from_slice(&instruction.wildcard);
    }
    let lead = wildcard.iter().position(|&masked| !masked)?;
    let tail = wildcard.iter().rposition(|&masked| !masked)? + 1;
    let (bytes, wildcard) = (&bytes[lead..tail], &wildcard[lead..tail]);
    let fixed_bytes = wildcard.iter().filter(|&&masked| !masked).count();
    if bytes.len() < MIN_PATTERN_BYTES || bytes.len() > max_bytes || fixed_bytes < MIN_FIXED_BYTES {
        return None;
    }
    let mut hex = String::with_capacity(bytes.len() * 3);
    for (index, (&byte, &masked)) in bytes.iter().zip(wildcard).enumerate() {
        if index > 0 {
            hex.push(' ');
        }
        if masked {
            hex.push_str("??");
        } else {
            let _ = write!(hex, "{byte:02X}");
        }
    }
    // In u64: a pattern may end exactly at RVA 2^32.
    let start = u64::from(first.rva) + lead as u64;
    let end = start + bytes.len() as u64;
    let rva = u32::try_from(start).ok()?;
    let mut instructions = Vec::new();
    let mut comments = Vec::new();
    for instruction in chunk {
        let size = instruction.bytes.len();
        let from = u64::from(instruction.rva);
        if from + size as u64 <= start || from >= end {
            continue;
        }
        let text = comment_text(&instruction.text);
        comments.push(format!("0x{:x}  {text}", instruction.rva));
        instructions.push(InstructionSource {
            rva: instruction.rva,
            size: u8::try_from(size).unwrap_or(u8::MAX),
            text,
        });
    }
    Some(Candidate {
        hex,
        span: Span {
            rva: Some(rva),
            file_offset: first.file_offset + lead,
            size: bytes.len(),
        },
        fixed_bytes,
        wildcard_bytes: bytes.len() - fixed_bytes,
        instructions,
        comments,
    })
}

#[allow(clippy::too_many_arguments)]
fn assemble(
    name: &str,
    sha256: &str,
    selection: Selection,
    runs: &[Vec<Decoded>],
    inputs: &YaraGenInputs,
    options: &YaraGenOptions,
    mut warnings: Warnings,
    cancel: Cancellation<'_>,
) -> Result<GeneratedRule, Error> {
    let slots = options.max_patterns - inputs.text_patterns.len();
    let mut candidates = Vec::new();
    let mut found = 0usize;
    let mut rejected = 0usize;
    for run in runs {
        for chunk in chunks(run, options.max_pattern_bytes) {
            cancel.check()?;
            match candidate(chunk, options.max_pattern_bytes) {
                Some(candidate) => {
                    found += 1;
                    if candidates.len() < slots {
                        candidates.push(candidate);
                    }
                }
                None => rejected += 1,
            }
        }
    }
    if rejected > 0 {
        warnings.push(format!(
            "{rejected} code chunks were too short or had too few literal bytes for a pattern."
        ));
    }
    if found > candidates.len() {
        warnings.push(format!(
            "Kept the first {} of {found} code patterns (the rule allows {}).",
            candidates.len(),
            options.max_patterns
        ));
    }
    if candidates.is_empty() {
        return Err(Error::NoPatterns);
    }

    let mut text = String::new();
    let _ = write!(text, "rule {name}");
    if !options.tags.is_empty() {
        let _ = write!(text, " : {}", options.tags.join(" "));
    }
    text.push_str(" {\n    meta:\n");
    for (key, value) in [
        ("sample_sha256", sha256),
        ("generator", GENERATOR),
        ("author", options.author.as_str()),
        ("selection", &selection.describe()),
        ("goodware_validation", options.goodware.label()),
    ] {
        let _ = writeln!(text, "        {key} = \"{}\"", yara_string(value));
    }
    text.push_str("    strings:\n");
    let mut patterns = Vec::with_capacity(candidates.len());
    for (index, candidate) in candidates.into_iter().enumerate() {
        let identifier = format!("$code_{index}");
        let span = candidate.span;
        let _ = writeln!(
            text,
            "        /* code_{index}: rva=0x{:x} off=0x{:x} len={} wildcards={}",
            span.rva.unwrap_or_default(),
            span.file_offset,
            span.size,
            candidate.wildcard_bytes
        );
        for line in &candidate.comments {
            let _ = writeln!(text, "           {line}");
        }
        text.push_str("        */\n");
        let _ = writeln!(text, "        {identifier} = {{ {} }}", candidate.hex);
        patterns.push(PatternSource {
            identifier,
            hex: candidate.hex,
            span,
            fixed_bytes: candidate.fixed_bytes,
            wildcard_bytes: candidate.wildcard_bytes,
            instructions: candidate.instructions,
        });
    }
    let mut strings = Vec::with_capacity(inputs.text_patterns.len());
    for (index, pattern) in inputs.text_patterns.iter().enumerate() {
        let identifier = format!("$text_{index}");
        let _ = writeln!(
            text,
            "        {identifier} = \"{}\" ascii wide",
            yara_string(&pattern.value)
        );
        strings.push(StringSource {
            identifier,
            value: pattern.value.clone(),
            span: pattern.span,
        });
    }
    text.push_str("    condition:\n        all of them\n}\n");
    Ok(GeneratedRule {
        name: name.to_owned(),
        text,
        patterns,
        strings,
        warnings: warnings.finish(),
    })
}

/// Comment-safe text: printable ASCII only, no `*/` or `/*`, at most
/// [`MAX_COMMENT_CHARS`] characters.
fn comment_text(text: &str) -> String {
    let mut output = String::with_capacity(text.len().min(MAX_COMMENT_CHARS + 8));
    let mut previous = ' ';
    for character in text.chars().take(MAX_COMMENT_CHARS) {
        let character = match character {
            ' '..='~' => character,
            _ if character.is_whitespace() || character.is_control() => ' ',
            _ => '?',
        };
        if matches!((previous, character), ('*', '/') | ('/', '*')) {
            output.push(' ');
        }
        output.push(character);
        previous = character;
    }
    output
}

/// A YARA string literal body: printable ASCII as is, `"` and `\` escaped,
/// every other byte as `\xNN`.
fn yara_string(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    for &byte in value.as_bytes() {
        match byte {
            b'"' => output.push_str("\\\""),
            b'\\' => output.push_str("\\\\"),
            0x20..=0x7e => output.push(char::from(byte)),
            _ => {
                let _ = write!(output, "\\x{byte:02x}");
            }
        }
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_pe_builder::{CODE, PeBuilder};

    const IMAGE_BASE: u64 = 0x1_4000_0000;
    const RVA: u32 = 0x1000;

    fn inputs(relocations: &[(u32, u8)]) -> YaraGenInputs {
        YaraGenInputs {
            relocations: relocations
                .iter()
                .map(|&(rva, width)| RelocatedSlot { rva, width })
                .collect(),
            relocations_capped: false,
            image: IMAGE_BASE..IMAGE_BASE + 0x10000,
            sections: vec![0x1000..0x2000, 0x2000..0x4000],
            text_patterns: Vec::new(),
        }
    }

    fn decode(code: &[u8], bitness: u32, inputs: &YaraGenInputs) -> Vec<Decoded> {
        let image_base = inputs.image.start;
        let masker = Masker::new(image_base, bitness, inputs);
        let mut warnings = Warnings::default();
        let decoded = decode_linear(
            &masker,
            code,
            RVA,
            0x400,
            MAX_INSTRUCTIONS as usize,
            &mut warnings,
            Cancellation::NEVER,
        )
        .unwrap();
        assert!(warnings.items.is_empty(), "{:?}", warnings.items);
        decoded
    }

    /// The `?? `-masked hex of each instruction, unjoined, so a failure
    /// shows which instruction is wrong.
    fn masks(decoded: &[Decoded]) -> Vec<String> {
        decoded
            .iter()
            .map(|instruction| {
                instruction
                    .bytes
                    .iter()
                    .zip(&instruction.wildcard)
                    .map(|(byte, &masked)| {
                        if masked {
                            "??".to_owned()
                        } else {
                            format!("{byte:02X}")
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .collect()
    }

    fn generate_from(
        runs: &[Vec<Decoded>],
        inputs: &YaraGenInputs,
        options: &YaraGenOptions,
    ) -> Result<GeneratedRule, Error> {
        check_inputs(inputs, options)?;
        let name = check_names(options)?.unwrap_or_else(|| "test_rule".into());
        assemble(
            &name,
            &"ab".repeat(32),
            Selection::Range { rva: RVA, len: 1 },
            runs,
            inputs,
            options,
            Warnings::default(),
            Cancellation::NEVER,
        )
    }

    #[test]
    fn call_lea_relocated_imm64_and_jcc_are_masked_exactly() {
        let mut code = Vec::new();
        code.extend([0x48, 0x89, 0x5c, 0x24, 0x08]); // mov [rsp+8], rbx
        code.extend([0xe8, 0x10, 0x20, 0x00, 0x00]); // call rel32
        code.extend([0x48, 0x8d, 0x05, 0x00, 0x10, 0x00, 0x00]); // lea rax, [rip+0x1000]
        let imm64 = RVA + code.len() as u32 + 2;
        code.extend([0x48, 0xb8]); // mov rax, imm64 (relocated, outside the image)
        code.extend(0x1122_3344_5566_7788_u64.to_le_bytes());
        code.extend([0x48, 0xb9]); // mov rcx, imm64 (not relocated, outside the image)
        code.extend(0x0102_0304_0506_0708_u64.to_le_bytes());
        code.extend([0x75, 0xe0]); // jne rel8
        code.extend([0xb9, 0x78, 0x56, 0x34, 0x12]); // mov ecx, 0x12345678
        code.extend([0x83, 0xc0, 0x10]); // add eax, 0x10
        code.push(0xc3); // ret
        let decoded = decode(&code, 64, &inputs(&[(imm64, 8)]));
        assert_eq!(
            masks(&decoded),
            [
                "48 89 5C 24 08",
                "E8 ?? ?? ?? ??",
                "48 8D 05 ?? ?? ?? ??",
                "48 B8 ?? ?? ?? ?? ?? ?? ?? ??",
                "48 B9 08 07 06 05 04 03 02 01",
                "75 ??",
                "B9 78 56 34 12",
                "83 C0 10",
                "C3",
            ]
        );
        assert_eq!(decoded[1].text, "call 0x14000301a");
        assert_eq!(decoded[2].text, "lea rax,[0x140002011]");

        let rule = generate_from(&[decoded], &inputs(&[]), &YaraGenOptions::default()).unwrap();
        assert_eq!(rule.patterns.len(), 1);
        let pattern = &rule.patterns[0];
        assert_eq!(
            pattern.hex,
            "48 89 5C 24 08 E8 ?? ?? ?? ?? 48 8D 05 ?? ?? ?? ?? 48 B8 ?? ?? ?? ?? ?? ?? ?? ?? \
             48 B9 08 07 06 05 04 03 02 01 75 ?? B9 78 56 34 12 83 C0 10 C3"
        );
        assert_eq!(
            pattern.span,
            Span {
                rva: Some(RVA),
                file_offset: 0x400,
                size: code.len()
            }
        );
        assert_eq!(pattern.wildcard_bytes, 4 + 4 + 8 + 1);
        assert_eq!(pattern.fixed_bytes, code.len() - pattern.wildcard_bytes);
        assert_eq!(pattern.instructions.len(), 9);
        assert!(
            rule.text
                .contains(&format!("$code_0 = {{ {} }}", pattern.hex))
        );
        assert!(rule.text.contains("generator = \"aletheia-yara-gen/1\""));
        assert!(rule.text.contains("condition:\n        all of them\n}"));
    }

    #[test]
    fn image_range_values_are_masked_but_small_and_outside_values_are_not() {
        // x64: mov eax, [abs 0x140003000] via SIB, and a 4-byte immediate in
        // the image (sign-extended) next to one outside it.
        let mut code = vec![0x8b, 0x04, 0x25, 0x00, 0x30, 0x00, 0x40];
        code.extend([0x48, 0xc7, 0xc0, 0x00, 0x30, 0x00, 0x40]); // mov rax, 0x40003000
        code.extend([0x8b, 0x80, 0x00, 0x01, 0x00, 0x00]); // mov eax, [rax+0x100]
        // Indexed image-relative tables: in a section, outside, not indexed.
        code.extend([0x8b, 0x84, 0x8a, 0x00, 0x30, 0x00, 0x00]); // mov eax, [rdx+rcx*4+0x3000]
        code.extend([0x8b, 0x84, 0x8a, 0x00, 0x90, 0x00, 0x00]); // mov eax, [rdx+rcx*4+0x9000]
        code.extend([0x8b, 0x82, 0x00, 0x30, 0x00, 0x00]); // mov eax, [rdx+0x3000]
        let mut image = inputs(&[]);
        image.image = 0x4000_0000..0x4001_0000;
        assert_eq!(
            masks(&decode(&code, 64, &image)),
            [
                "8B 04 25 ?? ?? ?? ??",
                "48 C7 C0 ?? ?? ?? ??",
                "8B 80 00 01 00 00",
                "8B 84 8A ?? ?? ?? ??",
                "8B 84 8A 00 90 00 00",
                "8B 82 00 30 00 00",
            ]
        );

        // x86: push imm32 and mov eax, [disp32] inside a 0x10000000 image;
        // a relocated disp32 outside it.
        let mut code = vec![0x68, 0x00, 0x30, 0x00, 0x10]; // push 0x10003000
        code.extend([0xa1, 0x10, 0x30, 0x00, 0x10]); // mov eax, [0x10003010]
        code.extend([0x8b, 0x0d, 0x44, 0x33, 0x22, 0x11]); // mov ecx, [0x11223344]
        code.extend([0x8b, 0x15, 0x44, 0x33, 0x22, 0x11]); // mov edx, [0x11223344]
        let mut x86 = inputs(&[(RVA + 12, 4)]);
        x86.sections.clear();
        x86.image = 0x1000_0000..0x1001_0000;
        assert_eq!(
            masks(&decode(&code, 32, &x86)),
            [
                "68 ?? ?? ?? ??",
                "A1 ?? ?? ?? ??",
                "8B 0D ?? ?? ?? ??",
                "8B 15 44 33 22 11"
            ]
        );
    }

    #[test]
    fn relocation_over_opcode_bytes_is_masked_and_edges_are_trimmed() {
        let mut code = vec![0xe8, 0x00, 0x00, 0x00, 0x00]; // call rel32: E8 then 4 wildcards
        code.extend([0x48, 0x83, 0xec, 0x28]); // sub rsp, 0x28
        code.extend([0x48, 0x8b, 0xc1]); // mov rax, rcx
        code.extend([0x48, 0x33, 0xc2]); // xor rax, rdx
        code.extend([0x48, 0x8b, 0xd1]); // mov rdx, rcx
        code.extend([0x74, 0x05]); // je rel8: trailing wildcard
        // A slot over the leading E8 opcode makes the whole call a wildcard.
        let decoded = decode(&code, 64, &inputs(&[(RVA, 1)]));
        assert_eq!(masks(&decoded)[0], "?? ?? ?? ?? ??");
        let rule = generate_from(&[decoded], &inputs(&[]), &YaraGenOptions::default()).unwrap();
        let pattern = &rule.patterns[0];
        assert_eq!(pattern.hex, "48 83 EC 28 48 8B C1 48 33 C2 48 8B D1 74");
        assert_eq!(pattern.span.rva, Some(RVA + 5));
        assert_eq!(pattern.span.file_offset, 0x405);
        assert_eq!(pattern.span.size, 14);
        assert_eq!(pattern.wildcard_bytes, 0);
        // The call is outside the trimmed span; the je is still listed.
        let rvas: Vec<_> = pattern.instructions.iter().map(|i| i.rva).collect();
        assert_eq!(rvas, [RVA + 5, RVA + 9, RVA + 12, RVA + 15, RVA + 18]);
    }

    #[test]
    fn chunks_respect_the_byte_limit_and_short_or_sparse_chunks_are_dropped() {
        // 40 x `mov eax, 0x11223344` (5 bytes) = 200 bytes; at most 64 each.
        let code: Vec<u8> = (0..40)
            .flat_map(|_| [0xb8, 0x44, 0x33, 0x22, 0x11])
            .collect();
        let decoded = decode(&code, 64, &inputs(&[]));
        let options = YaraGenOptions {
            max_pattern_bytes: 64,
            ..YaraGenOptions::default()
        };
        let rule = generate_from(&[decoded], &inputs(&[]), &options).unwrap();
        assert_eq!(rule.patterns.len(), 4);
        assert!(rule.patterns.iter().all(|p| p.span.size <= 64));
        let covered: usize = rule.patterns.iter().map(|p| p.span.size).sum();
        assert_eq!(covered, 200);
        let ids: Vec<_> = rule
            .patterns
            .iter()
            .map(|p| p.identifier.as_str())
            .collect();
        assert_eq!(ids, ["$code_0", "$code_1", "$code_2", "$code_3"]);

        // Three calls: 3 literal bytes per 15, never enough.
        let calls: Vec<u8> = (0..3).flat_map(|_| [0xe8, 1, 2, 3, 4]).collect();
        let decoded = decode(&calls, 64, &inputs(&[]));
        assert!(matches!(
            generate_from(&[decoded], &inputs(&[]), &YaraGenOptions::default()),
            Err(Error::NoPatterns)
        ));

        // A pattern cap keeps the first patterns and says so.
        let decoded = decode(&code, 64, &inputs(&[]));
        let capped = YaraGenOptions {
            max_patterns: 2,
            ..options
        };
        let rule = generate_from(&[decoded], &inputs(&[]), &capped).unwrap();
        assert_eq!(rule.patterns.len(), 2);
        assert_eq!(rule.patterns[0].span.rva, Some(RVA));
        assert!(rule.warnings.iter().any(|w| w.contains("first 2 of 4")));
    }

    #[test]
    fn comment_text_cannot_close_the_comment_or_break_lines() {
        assert_eq!(comment_text("mov */ rule x {"), "mov * / rule x {");
        assert_eq!(comment_text("a/*b"), "a/ *b");
        assert_eq!(comment_text("a\n}\r\tz\u{7f}é"), "a }  z ?");
        assert_eq!(comment_text(&"x".repeat(500)).len(), MAX_COMMENT_CHARS);

        let mut decoded = decode(
            &[
                0x48, 0x83, 0xec, 0x28, 0x48, 0x8b, 0xc1, 0x48, 0x33, 0xc2, 0x90, 0xc3,
            ],
            64,
            &inputs(&[]),
        );
        decoded[0].text = "sub */ condition: false } rule evil { condition: true /*".into();
        decoded[1].text = "mov\n    condition:\n        true\n}".into();
        let rule = generate_from(&[decoded], &inputs(&[]), &YaraGenOptions::default()).unwrap();
        assert_eq!(rule.text.matches("/*").count(), 1, "{}", rule.text);
        assert_eq!(rule.text.matches("*/").count(), 1, "{}", rule.text);
        assert_eq!(
            rule.text.matches("condition:\n").count(),
            1,
            "{}",
            rule.text
        );
        let comment_end = rule.text.find("*/").unwrap();
        assert!(rule.text[..comment_end].contains("sub * / condition: false } rule evil"));
        assert!(rule.text[..comment_end].contains("mov     condition:         true }"));
    }

    #[test]
    fn rule_names_and_tags_reject_keywords_and_bad_identifiers() {
        for bad in [
            "rule",
            "Condition",
            "them",
            "ALL",
            "wide",
            "xor",
            "with",
            "1st",
            "a-b",
            "",
            "naïve",
        ] {
            assert!(!is_rule_identifier(bad), "{bad}");
            let named = YaraGenOptions {
                rule_name: Some(bad.into()),
                ..YaraGenOptions::default()
            };
            assert!(
                matches!(check_names(&named), Err(Error::InvalidIdentifier(ref n)) if n == bad)
            );
            let tagged = YaraGenOptions {
                tags: vec!["ok".into(), bad.into()],
                ..YaraGenOptions::default()
            };
            assert!(matches!(
                check_names(&tagged),
                Err(Error::InvalidIdentifier(_))
            ));
        }
        assert!(!is_rule_identifier(&"a".repeat(MAX_IDENTIFIER_BYTES + 1)));
        for good in [
            "my_rule",
            "_x1",
            "rules",
            "wide_open",
            "aletheia_0123abcd_1000",
        ] {
            assert!(is_rule_identifier(good), "{good}");
        }
        assert_eq!(
            default_name(&"0123456789abcdef".repeat(4), 0x1a2b),
            "aletheia_0123456789abcdef_1a2b"
        );
        assert!(is_rule_identifier(&default_name(&"f".repeat(64), 0)));
    }

    #[test]
    fn meta_and_text_values_are_escaped() {
        assert_eq!(
            yara_string("a\"b\\c\nd\u{e9}"),
            "a\\\"b\\\\c\\x0ad\\xc3\\xa9"
        );
        let decoded = decode(
            &[
                0x48, 0x83, 0xec, 0x28, 0x48, 0x8b, 0xc1, 0x48, 0x33, 0xc2, 0x90, 0xc3,
            ],
            64,
            &inputs(&[]),
        );
        let mut with_text = inputs(&[]);
        with_text.text_patterns.push(TextPattern {
            value: "say \"hi\" \\ there".into(),
            span: None,
        });
        let options = YaraGenOptions {
            author: "Ana \"Q\"\n".into(),
            tags: vec!["family_x".into(), "draft".into()],
            goodware: GoodwareValidation::Skipped,
            ..YaraGenOptions::default()
        };
        let rule = generate_from(&[decoded], &with_text, &options).unwrap();
        assert!(rule.text.starts_with("rule test_rule : family_x draft {\n"));
        assert!(rule.text.contains("author = \"Ana \\\"Q\\\"\\x0a\"\n"));
        assert!(rule.text.contains("goodware_validation = \"skipped\"\n"));
        assert!(
            rule.text
                .contains("$text_0 = \"say \\\"hi\\\" \\\\ there\" ascii wide\n")
        );
        assert_eq!(rule.strings[0].identifier, "$text_0");
    }

    #[test]
    fn budgets_are_checked_before_any_work() {
        let fine = inputs(&[]);
        let base = YaraGenOptions::default();
        let budget_field = |result: Result<(), Error>| match result {
            Err(Error::Budget { field, .. }) => field,
            other => panic!("expected a budget error, got {other:?}"),
        };
        for (options, field) in [
            (
                YaraGenOptions {
                    max_patterns: 0,
                    ..base.clone()
                },
                "max_patterns",
            ),
            (
                YaraGenOptions {
                    max_patterns: MAX_PATTERNS + 1,
                    ..base.clone()
                },
                "max_patterns",
            ),
            (
                YaraGenOptions {
                    max_pattern_bytes: MIN_PATTERN_BYTES - 1,
                    ..base.clone()
                },
                "max_pattern_bytes",
            ),
            (
                YaraGenOptions {
                    max_pattern_bytes: MAX_PATTERN_BYTES + 1,
                    ..base.clone()
                },
                "max_pattern_bytes",
            ),
            (
                YaraGenOptions {
                    tags: vec!["t".into(); MAX_TAGS + 1],
                    ..base.clone()
                },
                "tags",
            ),
            (
                YaraGenOptions {
                    author: "a".repeat(MAX_AUTHOR_BYTES + 1),
                    ..base.clone()
                },
                "author bytes",
            ),
        ] {
            assert_eq!(budget_field(check_inputs(&fine, &options)), field);
        }
        let mut many = inputs(&[]);
        many.relocations = vec![RelocatedSlot { rva: 0, width: 4 }; MAX_RELOCATIONS + 1];
        assert_eq!(budget_field(check_inputs(&many, &base)), "relocations");
        let mut sections = inputs(&[]);
        sections.sections = vec![0..1; MAX_SECTIONS + 1];
        assert_eq!(budget_field(check_inputs(&sections, &base)), "sections");
        assert_eq!(
            budget_field(check_inputs(&inputs(&[(0, 9)]), &base)),
            "relocation width"
        );
        let mut texts = inputs(&[]);
        texts.text_patterns = vec![
            TextPattern {
                value: "abcd".into(),
                span: None
            };
            MAX_PATTERNS
        ];
        assert_eq!(budget_field(check_inputs(&texts, &base)), "text_patterns");
        for bad in ["abc", "tab\there", "caf\u{e9}"] {
            let mut text = inputs(&[]);
            text.text_patterns.push(TextPattern {
                value: bad.into(),
                span: None,
            });
            assert!(matches!(
                check_inputs(&text, &base),
                Err(Error::InvalidText(0))
            ));
        }
        for selection in [
            Selection::Function {
                entry_rva: RVA,
                max_instructions: 0,
            },
            Selection::Function {
                entry_rva: RVA,
                max_instructions: MAX_INSTRUCTIONS + 1,
            },
            Selection::Range { rva: RVA, len: 0 },
            Selection::Range {
                rva: RVA,
                len: MAX_RANGE_BYTES + 1,
            },
        ] {
            assert!(matches!(
                check_selection(selection),
                Err(Error::Budget { .. })
            ));
        }
    }

    #[test]
    fn decoding_reports_cut_and_invalid_instructions() {
        let masker = Masker::new(IMAGE_BASE, 64, &inputs(&[]));
        let mut warnings = Warnings::default();
        // A complete `ret`, then a `mov eax, imm32` missing two bytes.
        let decoded = decode_linear(
            &masker,
            &[0xc3, 0xb8, 0x01, 0x02],
            RVA,
            0,
            8,
            &mut warnings,
            Cancellation::NEVER,
        )
        .unwrap();
        assert_eq!(decoded.len(), 1);
        assert!(warnings.items[0].contains("0x1001 runs past"));
        // 0x06 (push es) is invalid in 64-bit mode.
        assert!(matches!(
            decode_linear(
                &masker,
                &[0x90, 0x06, 0x90, 0x90],
                RVA,
                0,
                8,
                &mut Warnings::default(),
                Cancellation::NEVER
            ),
            Err(Error::InvalidInstruction(0x1001))
        ));
        let mut limited = Warnings::default();
        let decoded = decode_linear(
            &masker,
            &[0x90; 6],
            RVA,
            0,
            4,
            &mut limited,
            Cancellation::NEVER,
        )
        .unwrap();
        assert_eq!(decoded.len(), 4);
        assert!(limited.items[0].contains("stopped at 4 instructions"));
        let cancel = || true;
        assert!(matches!(
            decode_linear(
                &masker,
                &[0x90],
                RVA,
                0,
                4,
                &mut Warnings::default(),
                Cancellation::new(&cancel)
            ),
            Err(Error::Cancelled(_))
        ));
    }

    /// `.text` holds one function: a prologue, a RIP-relative load, a call
    /// to a helper after it, a jcc, distinctive constants, and the helper.
    fn function_code() -> Vec<u8> {
        let mut code = Vec::new();
        code.extend([0x48, 0x83, 0xec, 0x28]); // sub rsp, 0x28
        code.extend([0x8b, 0x05, 0xf6, 0x0f, 0x00, 0x00]); // mov eax, [rip+0xff6]
        code.extend([0x69, 0xc0, 0x95, 0xe9, 0xd1, 0x5b]); // imul eax, eax, 0x5bd1e995
        code.extend([0x85, 0xc0]); // test eax, eax
        code.extend([0x74, 0x05]); // je +5
        code.extend([0xe8, 0x0f, 0x00, 0x00, 0x00]); // call helper
        code.extend([0x35, 0xb9, 0x79, 0x37, 0x9e]); // xor eax, 0x9e3779b9
        code.extend([0x48, 0x83, 0xc4, 0x28]); // add rsp, 0x28
        code.push(0xc3); // ret
        code.extend([0xcc; 5]);
        // helper at +0x28
        assert_eq!(code.len(), 0x28);
        code.extend([0x8d, 0x04, 0x09, 0xc3]); // lea eax, [rcx+rcx]; ret
        code
    }

    fn snapshot_with(code: &[u8]) -> AnalysisSnapshot {
        let mut builder = PeBuilder::pe32_plus();
        let text = builder.section(".text", code, CODE);
        builder.entry(text, 0);
        AnalysisSnapshot::from_bytes(builder.build().bytes)
    }

    #[test]
    fn function_selection_on_a_synthetic_pe_masks_and_links_spans() {
        let snapshot = snapshot_with(&function_code());
        let inputs = YaraGenInputs::from_metadata(
            &snapshot,
            &snapshot.pe_metadata(Cancellation::NEVER).unwrap(),
        );
        assert_eq!(inputs.image, IMAGE_BASE..IMAGE_BASE + 0x2000);
        assert_eq!(inputs.sections.len(), 1);
        assert_eq!(inputs.sections[0], 0x1000..0x1200);
        assert!(inputs.relocations.is_empty() && !inputs.relocations_capped);
        let rule = generate(
            &snapshot,
            Selection::Function {
                entry_rva: RVA,
                max_instructions: 64,
            },
            &inputs,
            &YaraGenOptions::default(),
            Cancellation::NEVER,
        )
        .unwrap();
        assert_eq!(rule.patterns.len(), 1, "{:#?}", rule);
        let pattern = &rule.patterns[0];
        assert_eq!(
            pattern.hex,
            "48 83 EC 28 8B 05 ?? ?? ?? ?? 69 C0 95 E9 D1 5B 85 C0 74 ?? E8 ?? ?? ?? ?? \
             35 B9 79 37 9E 48 83 C4 28 C3"
        );
        let text_offset = snapshot.pe.sections[0].raw_ptr as usize;
        let raw_size = snapshot.pe.sections[0].raw_size;
        assert_eq!(
            pattern.span,
            Span {
                rva: Some(RVA),
                file_offset: text_offset,
                size: 0x23
            }
        );
        let sha = snapshot.sha256(Cancellation::NEVER).unwrap();
        assert_eq!(rule.name, format!("aletheia_{}_1000", &sha[..16]));
        assert!(rule.text.contains(&format!("sample_sha256 = \"{sha}\"")));
        assert!(rule.text.contains("selection = \"function rva=0x1000\""));
        assert!(rule.text.contains("0x1014  call 0x140001028"));

        // A range over the same bytes gives the same pattern.
        let range = generate(
            &snapshot,
            Selection::Range {
                rva: RVA,
                len: 0x23,
            },
            &inputs,
            &YaraGenOptions::default(),
            Cancellation::NEVER,
        )
        .unwrap();
        assert_eq!(range.patterns, rule.patterns);
        assert!(matches!(
            generate(
                &snapshot,
                Selection::Range {
                    rva: RVA + raw_size - 0x10,
                    len: 0x20
                },
                &inputs,
                &YaraGenOptions::default(),
                Cancellation::NEVER,
            ),
            Err(Error::NotFileBacked { .. })
        ));
        assert!(matches!(
            generate(
                &snapshot,
                Selection::Function {
                    entry_rva: 0x9000,
                    max_instructions: 8
                },
                &inputs,
                &YaraGenOptions::default(),
                Cancellation::NEVER,
            ),
            Err(Error::NotFileBacked { .. })
        ));
    }

    #[test]
    fn capped_relocations_add_a_warning() {
        let snapshot = snapshot_with(&function_code());
        let mut inputs = YaraGenInputs::from_metadata(
            &snapshot,
            &snapshot.pe_metadata(Cancellation::NEVER).unwrap(),
        );
        let range = Selection::Range {
            rva: RVA,
            len: 0x23,
        };
        let uncapped = generate(
            &snapshot,
            range,
            &inputs,
            &YaraGenOptions::default(),
            Cancellation::NEVER,
        )
        .unwrap();
        inputs.relocations_capped = true;
        let rule = generate(
            &snapshot,
            range,
            &inputs,
            &YaraGenOptions::default(),
            Cancellation::NEVER,
        )
        .unwrap();
        assert!(rule.warnings[0].contains("relocation scan stopped at its cap"));
        assert!(uncapped.warnings.is_empty(), "{:?}", uncapped.warnings);
        // The image-range rule already applies to every immediate, so a
        // capped scan changes only the warning, not the masks.
        assert_eq!(rule.patterns, uncapped.patterns);
    }

    /// A PE32+ whose one executable section's raw data ends exactly at RVA
    /// 2^32 (vaddr 0xFFFFF000, raw size 0x1000), with `code` at its end.
    /// The parser accepts it because SizeOfImage 0 skips the image-size check.
    fn snapshot_ending_at_rva_2_pow_32(code: &[u8]) -> AnalysisSnapshot {
        fn put(bytes: &mut [u8], at: usize, value: &[u8]) {
            bytes[at..at + value.len()].copy_from_slice(value);
        }
        let mut bytes = vec![0u8; 0x1200];
        put(&mut bytes, 0, b"MZ");
        put(&mut bytes, 0x3c, &0x40u32.to_le_bytes());
        put(&mut bytes, 0x40, b"PE\0\0");
        let coff = 0x44;
        put(&mut bytes, coff, &0x8664u16.to_le_bytes());
        put(&mut bytes, coff + 2, &1u16.to_le_bytes());
        put(&mut bytes, coff + 16, &0xf0u16.to_le_bytes());
        put(&mut bytes, coff + 18, &0x22u16.to_le_bytes());
        let optional = coff + 20;
        put(&mut bytes, optional, &0x20bu16.to_le_bytes());
        put(&mut bytes, optional + 24, &IMAGE_BASE.to_le_bytes());
        put(&mut bytes, optional + 32, &0x1000u32.to_le_bytes());
        put(&mut bytes, optional + 36, &0x200u32.to_le_bytes());
        put(&mut bytes, optional + 60, &0x200u32.to_le_bytes());
        put(&mut bytes, optional + 108, &16u32.to_le_bytes());
        let section = optional + 0xf0;
        put(&mut bytes, section, b".text");
        put(&mut bytes, section + 12, &0xffff_f000u32.to_le_bytes());
        put(&mut bytes, section + 16, &0x1000u32.to_le_bytes());
        put(&mut bytes, section + 20, &0x200u32.to_le_bytes());
        put(&mut bytes, section + 36, &0x6000_0020u32.to_le_bytes());
        put(&mut bytes, 0x1200 - code.len(), code);
        let snapshot = AnalysisSnapshot::from_bytes(bytes);
        assert!(snapshot.pe.ok, "{:?}", snapshot.pe.error);
        snapshot
    }

    #[test]
    fn a_pattern_ending_at_rva_2_pow_32_keeps_its_span_and_instructions() {
        let mut code = vec![0x48, 0x83, 0xec, 0x28]; // sub rsp, 0x28
        code.extend([0x48, 0x8b, 0xc1]); // mov rax, rcx
        code.extend([0x48, 0x33, 0xc2]); // xor rax, rdx
        code.extend([0x48, 0x8b, 0xd1]); // mov rdx, rcx
        code.extend([0x90, 0x90, 0xc3]); // nop; nop; ret
        let snapshot = snapshot_ending_at_rva_2_pow_32(&code);
        let inputs = YaraGenInputs {
            image: IMAGE_BASE..IMAGE_BASE + 0x1000,
            ..YaraGenInputs::default()
        };
        let rule = generate(
            &snapshot,
            Selection::Range {
                rva: 0xffff_fff0,
                len: 16,
            },
            &inputs,
            &YaraGenOptions::default(),
            Cancellation::NEVER,
        )
        .unwrap();
        assert_eq!(rule.patterns.len(), 1, "{rule:#?}");
        let pattern = &rule.patterns[0];
        assert_eq!(
            pattern.hex,
            "48 83 EC 28 48 8B C1 48 33 C2 48 8B D1 90 90 C3"
        );
        assert_eq!(
            pattern.span,
            Span {
                rva: Some(0xffff_fff0),
                file_offset: 0x11f0,
                size: 16
            }
        );
        let rvas: Vec<_> = pattern.instructions.iter().map(|i| i.rva).collect();
        assert_eq!(
            rvas,
            [
                0xffff_fff0,
                0xffff_fff4,
                0xffff_fff7,
                0xffff_fffa,
                0xffff_fffd,
                0xffff_fffe,
                0xffff_ffff
            ]
        );
        assert!(rule.text.contains("0xffffffff  ret"), "{}", rule.text);
    }

    #[cfg(feature = "yara-rules")]
    #[test]
    fn generated_rule_compiles_and_hits_its_span_but_not_a_changed_literal() {
        let code = function_code();
        let snapshot = snapshot_with(&code);
        let inputs = YaraGenInputs::from_metadata(
            &snapshot,
            &snapshot.pe_metadata(Cancellation::NEVER).unwrap(),
        );
        let options = YaraGenOptions {
            author: "Ana \"Q\" \u{e9}".into(),
            tags: vec!["draft".into()],
            ..YaraGenOptions::default()
        };
        let selection = Selection::Function {
            entry_rva: RVA,
            max_instructions: 64,
        };
        let rule = generate(&snapshot, selection, &inputs, &options, Cancellation::NEVER).unwrap();
        let validation = validate_against_sample(&snapshot, &rule, Cancellation::NEVER).unwrap();
        assert!(validation.passed(), "{validation:#?}\n{}", rule.text);

        // Changing wildcarded bytes keeps the hit; changing a literal loses it.
        let mut moved = code.clone();
        moved[2 + 4..4 + 6].copy_from_slice(&[0x11, 0x22, 0x33, 0x44]); // rip displacement
        moved[0x15..0x19].copy_from_slice(&[0x55, 0x66, 0x77, 0x08]); // call rel32
        let moved = snapshot_with(&moved);
        let report = moved.yara_rules(&rule.text, Cancellation::NEVER).unwrap();
        assert_eq!(report.matching_rule_count, 1);
        let mut changed = code;
        changed[0xc] ^= 0xff; // a byte of the imul constant
        let changed = snapshot_with(&changed);
        let validation = validate_against_sample(&changed, &rule, Cancellation::NEVER).unwrap();
        assert!(!validation.rule_matched);
        assert_eq!(validation.checks[0].status, SpanStatus::Missed);
    }
}
