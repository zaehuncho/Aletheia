//! Target checks against the bound sample.
//!
//! The journal does not read the sample. The caller hands it a
//! [`SampleRanges`]: the RVA ranges that are file-backed executable code, the
//! RVA ranges that lie inside a section, and the file length. Built with
//! [`SampleRanges::from_snapshot`], the code ranges answer exactly what
//! `AnalysisSnapshot::has_file_backed_code_at` answers.

use super::kinds::{self, KindSpec};
use super::{AnnotationKey, Error, Reason, Target};
use crate::analysis::AnalysisSnapshot;
use crate::decompile::ast::VarAnchor;
use crate::project::Bookmark;
use std::ops::Range;

/// Most ranges of one class [`SampleRanges::new`] accepts.
pub const MAX_RANGES: usize = 4096;

/// The parts of the bound sample a journal target may point at.
///
/// Ranges are half-open, sorted, and merged when they overlap or touch.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SampleRanges {
    code: Vec<(u64, u64)>,
    image: Vec<(u64, u64)>,
    file_len: u64,
}

impl SampleRanges {
    /// Ranges from the caller: `code` is file-backed executable code, `image`
    /// is every RVA inside a section, `file_len` is the sample's byte length.
    /// At most [`MAX_RANGES`] ranges of each class; a range whose end is
    /// before its start is refused; empty ranges are ignored.
    pub fn new(code: &[Range<u64>], image: &[Range<u64>], file_len: u64) -> Result<Self, Error> {
        Ok(Self {
            code: normalize(code)?,
            image: normalize(image)?,
            file_len,
        })
    }

    /// The ranges of a parsed sample. An RVA is code exactly when
    /// `snapshot.has_file_backed_code_at(rva)` holds: the first section whose
    /// span holds the RVA is executable, the RVA is inside its raw data, and
    /// the whole raw data lies inside the file. The image is the union of the
    /// section spans (`vaddr .. vaddr + max(vsize, raw_size)`).
    pub fn from_snapshot(snapshot: &AnalysisSnapshot) -> Self {
        let file_len = snapshot.byte_len() as u64;
        let mut code = Vec::new();
        let mut claimed: Vec<(u64, u64)> = Vec::new();
        for section in &snapshot.pe.sections {
            let start = u64::from(section.vaddr);
            let span_end = start + u64::from(section.vsize.max(section.raw_size));
            let raw_end = u64::from(section.raw_ptr) + u64::from(section.raw_size);
            if section.executable && section.raw_size > 0 && raw_end <= file_len {
                // An earlier section that spans an RVA answers for it first.
                let mut pieces = vec![(start, start + u64::from(section.raw_size))];
                for &(taken_start, taken_end) in &claimed {
                    pieces = subtract(pieces, taken_start, taken_end);
                }
                code.extend(pieces);
            }
            if span_end > start {
                claimed.push((start, span_end));
            }
        }
        Self {
            code: merge_spans(code),
            image: merge_spans(claimed),
            file_len,
        }
    }

    /// File-backed executable code. RVA 0 is never code.
    pub fn is_code(&self, rva: u32) -> bool {
        rva != 0 && contains(&self.code, u64::from(rva))
    }

    /// Inside some section's span.
    pub fn in_image(&self, rva: u32) -> bool {
        contains(&self.image, u64::from(rva))
    }

    /// Before the end of the sample.
    pub fn in_file(&self, offset: u32) -> bool {
        u64::from(offset) < self.file_len
    }

    pub fn code_ranges(&self) -> impl Iterator<Item = Range<u64>> + '_ {
        self.code.iter().map(|&(start, end)| start..end)
    }

    pub fn image_ranges(&self) -> impl Iterator<Item = Range<u64>> + '_ {
        self.image.iter().map(|&(start, end)| start..end)
    }

    pub fn file_len(&self) -> u64 {
        self.file_len
    }
}

/// Check one key's target against the bound sample.
///
/// - Function names, comments, and signatures, and code bookmarks (entry and
///   instruction): [`Reason::NotCode`] unless file-backed code.
/// - Hex bookmarks and `file_offset` targets: [`Reason::OutsideFile`].
/// - `function`, `instruction`, and `operand` targets: every RVA they hold
///   must be code, for every kind.
/// - `rva` targets and `global` anchors: [`Reason::OutsideImage`] unless
///   inside a section, for kinds in `kinds` only. An opaque kind's meaning is
///   unknown here, so those targets are not checked and the op round-trips.
/// - Sample labels, actors, and `name` targets: no sample check.
///
/// Kind validators that need more (such as T11-M16's `program.*` section
/// rules) run on top of this.
pub fn check_target(
    key: &AnnotationKey,
    kinds: &[KindSpec],
    ranges: &SampleRanges,
) -> Result<(), Reason> {
    let code = |rva: u32| ranges.is_code(rva).then_some(()).ok_or(Reason::NotCode);
    let image = |rva: u32| {
        ranges
            .in_image(rva)
            .then_some(())
            .ok_or(Reason::OutsideImage)
    };
    let file = |offset: u32| {
        ranges
            .in_file(offset)
            .then_some(())
            .ok_or(Reason::OutsideFile)
    };
    match key {
        AnnotationKey::FunctionName { rva }
        | AnnotationKey::FunctionComment { rva }
        | AnnotationKey::FunctionSignature { rva } => code(*rva),
        AnnotationKey::Bookmark {
            bookmark:
                Bookmark::Code {
                    entry_rva,
                    instruction_rva,
                },
        } => {
            code(*entry_rva)?;
            instruction_rva.map_or(Ok(()), code)
        }
        AnnotationKey::Bookmark {
            bookmark: Bookmark::Hex { file_offset },
        } => file(*file_offset),
        AnnotationKey::SampleLabel { .. } | AnnotationKey::Actor { .. } => Ok(()),
        AnnotationKey::Ext { ext, target } => {
            let known = kinds::lookup(kinds, ext).is_some();
            match target {
                Target::Rva { rva } if known => image(*rva),
                Target::Rva { .. } | Target::Name { .. } => Ok(()),
                Target::FileOffset { offset } => file(*offset),
                Target::Function { rva, anchor } => {
                    code(*rva)?;
                    match anchor {
                        Some(VarAnchor::Global { rva }) if known => image(*rva),
                        _ => Ok(()),
                    }
                }
                Target::Instruction {
                    function_rva, rva, ..
                }
                | Target::Operand {
                    function_rva, rva, ..
                } => {
                    code(*function_rva)?;
                    code(*rva)
                }
            }
        }
    }
}

fn normalize(ranges: &[Range<u64>]) -> Result<Vec<(u64, u64)>, Error> {
    if ranges.len() > MAX_RANGES {
        return Err(Error::Ranges("too many ranges"));
    }
    if ranges.iter().any(|range| range.end < range.start) {
        return Err(Error::Ranges("a range ends before it starts"));
    }
    Ok(merge_spans(
        ranges
            .iter()
            .map(|range| (range.start, range.end))
            .collect(),
    ))
}

/// Sort, drop empty spans, and join spans that overlap or touch.
fn merge_spans(mut spans: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    spans.retain(|&(start, end)| start < end);
    spans.sort_unstable();
    let mut out: Vec<(u64, u64)> = Vec::with_capacity(spans.len());
    for (start, end) in spans {
        match out.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => out.push((start, end)),
        }
    }
    out
}

fn subtract(pieces: Vec<(u64, u64)>, cut_start: u64, cut_end: u64) -> Vec<(u64, u64)> {
    let mut out = Vec::with_capacity(pieces.len() + 1);
    for (start, end) in pieces {
        if cut_end <= start || cut_start >= end {
            out.push((start, end));
            continue;
        }
        if start < cut_start {
            out.push((start, cut_start));
        }
        if cut_end < end {
            out.push((cut_end, end));
        }
    }
    out
}

/// `spans` is sorted and disjoint.
fn contains(spans: &[(u64, u64)], value: u64) -> bool {
    let after = spans.partition_point(|&(start, _)| start <= value);
    after > 0 && value < spans[after - 1].1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caller_ranges_are_normalized_and_bounded() {
        let ranges = SampleRanges::new(&[0x20..0x30, 0x10..0x20, 0x40..0x40], &[], 0x100).unwrap();
        assert_eq!(ranges.code_ranges().collect::<Vec<_>>(), vec![0x10..0x30]);
        assert!(ranges.is_code(0x10) && ranges.is_code(0x2f));
        assert!(!ranges.is_code(0x30) && !ranges.is_code(0xf) && !ranges.is_code(0x40));
        assert!(ranges.in_file(0xff) && !ranges.in_file(0x100));
        let zero = SampleRanges::new(std::slice::from_ref(&(0..0x10)), &[], 0).unwrap();
        assert!(!zero.is_code(0) && zero.is_code(1));
        let backwards = Range { start: 5, end: 4 };
        assert!(matches!(
            SampleRanges::new(std::slice::from_ref(&backwards), &[], 0),
            Err(Error::Ranges(_))
        ));
        let many: Vec<Range<u64>> = (0..=MAX_RANGES as u64).map(|n| n * 2..n * 2 + 1).collect();
        assert!(matches!(
            SampleRanges::new(&many, &[], 0),
            Err(Error::Ranges(_))
        ));
        assert!(SampleRanges::new(&many[..MAX_RANGES], &[], 0).is_ok());
    }

    #[test]
    fn subtraction_keeps_only_the_uncovered_parts() {
        assert_eq!(subtract(vec![(10, 20)], 12, 15), vec![(10, 12), (15, 20)]);
        assert_eq!(subtract(vec![(10, 20)], 0, 10), vec![(10, 20)]);
        assert_eq!(subtract(vec![(10, 20)], 20, 30), vec![(10, 20)]);
        assert_eq!(subtract(vec![(10, 20)], 5, 25), Vec::<(u64, u64)>::new());
        assert_eq!(subtract(vec![(10, 20)], 15, 25), vec![(10, 15)]);
    }
}
