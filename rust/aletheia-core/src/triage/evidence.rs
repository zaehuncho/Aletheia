use crate::analysis::{AnalysisSnapshot, MAX_MAPPED_CODE_BYTES};
use crate::cancellation::{Cancellation, Cancelled};
use crate::disasm::{self, DisassemblyDiagnostics, DisassemblyLimits, Instruction};
use crate::pe::{self, PeInfo, X64FunctionTable, metadata::Span};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, VecDeque};
use std::ops::Range;

pub(crate) const MAX_ROOTS: usize = 512;
pub(crate) const MAX_INSTRUCTIONS: usize = 32_768;
pub(crate) const MAX_REFERENCES_PER_HIT: usize = 8;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReferenceScan {
    pub candidate_roots: usize,
    pub admitted_roots: usize,
    pub decoded_instructions: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostics: Option<DisassemblyDiagnostics>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReferenceKind {
    Data,
    ControlFlow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reference {
    pub instruction: Span,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function_rva: Option<u32>,
    pub target_rva: u32,
    pub target_file_offset: usize,
    pub kind: ReferenceKind,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct References {
    pub reference_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub references: Vec<Reference>,
}

pub(crate) struct CodeScan {
    pub(super) bitness: Option<u32>,
    pub(crate) instructions: Vec<Instruction>,
    pub(super) entries: Vec<u64>,
    pub(crate) coverage: ReferenceScan,
}

pub(crate) fn scan(
    snapshot: &AnalysisSnapshot,
    warnings: &mut Vec<String>,
    cancel: Cancellation<'_>,
) -> Result<CodeScan, Cancelled> {
    cancel.check()?;
    let pe = &snapshot.pe;
    let candidates = &snapshot.function_catalog.candidates;
    let mut result = CodeScan {
        bitness: None,
        instructions: Vec::new(),
        entries: Vec::new(),
        coverage: ReferenceScan {
            candidate_roots: candidates.len(),
            ..ReferenceScan::default()
        },
    };
    if !pe.ok {
        warnings.push("Instruction references require a valid PE image.".into());
        return Ok(result);
    }
    let bits = match snapshot.instruction_bitness() {
        Ok(bits) => bits,
        Err(error) => {
            warnings.push(error.to_string());
            return Ok(result);
        }
    };
    let fits = |section: &pe::Section| {
        section.executable
            && section.raw_size != 0
            && section.raw_size as usize <= MAX_MAPPED_CODE_BYTES
    };
    let preferred = pe
        .sections
        .iter()
        .position(|section| fits(section) && section.contains_rva(pe.entry_rva))
        .or_else(|| pe.sections.iter().position(fits));
    let Some(preferred) = preferred else {
        warnings.push("No executable section fits the instruction reference scan budget.".into());
        return Ok(result);
    };
    let (regions, map_warnings) = match snapshot.mapped_regions(preferred, MAX_MAPPED_CODE_BYTES) {
        Ok(mapped) => mapped,
        Err(error) => {
            warnings.push(error.to_string());
            return Ok(result);
        }
    };
    warnings.extend(map_warnings);
    let mut entries = Vec::new();
    // The entry point is tried before RVA-ordered metadata roots.
    let roots = std::iter::once(pe.entry_rva)
        .filter(|&entry| entry != 0)
        .chain(
            candidates
                .iter()
                .filter_map(|entry| (entry.rva != pe.entry_rva).then_some(entry.rva)),
        );
    for rva in roots {
        cancel.check()?;
        let Some(va) = pe.image_base.checked_add(u64::from(rva)) else {
            continue;
        };
        if regions.iter().any(|region| {
            va.checked_sub(region.base)
                .is_some_and(|delta| delta < region.bytes.len() as u64)
        }) {
            if entries.len() == MAX_ROOTS {
                warnings.push(format!(
                    "Instruction reference scan reached its {MAX_ROOTS}-root budget."
                ));
                break;
            }
            entries.push(va);
        }
    }
    if entries.is_empty() {
        warnings.push("No file-backed code entry was available for instruction references.".into());
        return Ok(result);
    }
    if entries.len() < candidates.len() && entries.len() < MAX_ROOTS {
        warnings.push(
            "Some metadata roots were outside the mapped instruction-reference regions.".into(),
        );
    }
    result.coverage.admitted_roots = entries.len();
    let limits = DisassemblyLimits {
        max_instructions: MAX_INSTRUCTIONS,
        max_decode_attempts: MAX_INSTRUCTIONS * 4,
        max_work_items: MAX_INSTRUCTIONS * 4,
        follow_calls: true,
    };
    let decoded =
        disasm::disassemble_regions_cancellable(&regions, &entries, bits, limits, cancel)?;
    if let Some(reason) = decoded.diagnostics.stop_reason {
        warnings.push(format!("Instruction reference scan stopped at {reason:?}."));
    }
    if decoded.diagnostics.invalid_instructions != 0 {
        warnings.push("Invalid instructions ended some reference scan paths.".into());
    }
    let unresolved = decoded
        .instructions
        .iter()
        .filter(|i| (i.is_call || i.is_jmp) && i.target.is_none())
        .count();
    if unresolved != 0 {
        warnings.push(format!(
            "{unresolved} indirect calls or jumps were unresolved in the reference scan."
        ));
    }
    result.coverage.decoded_instructions = decoded.instructions.len();
    result.bitness = Some(bits);
    result.coverage.diagnostics = Some(decoded.diagnostics);
    result.instructions = decoded.instructions;
    result.entries = decoded.function_entries;
    Ok(result)
}

pub(crate) struct Index<'a> {
    raw: &'a [u8],
    pe: &'a PeInfo,
    by_offset: Vec<Reference>,
    pub(super) sites: Vec<Site<'a>>,
}

pub(super) struct Site<'a> {
    pub(super) instruction: &'a Instruction,
    pub(super) source: Span,
    pub(super) function_rva: Option<u32>,
}

impl<'a> Index<'a> {
    pub(crate) fn new(
        raw: &'a [u8],
        pe: &'a PeInfo,
        functions: &X64FunctionTable,
        code: &'a CodeScan,
        cancel: Cancellation<'_>,
    ) -> Result<Self, Cancelled> {
        let mut index = Self {
            raw,
            pe,
            by_offset: Vec::new(),
            sites: Vec::new(),
        };
        let owners = function_owners(code, cancel)?;
        let mut ranges = functions.ranges.iter().peekable();
        let mut active = BTreeSet::new();
        let mut furthest_end = 0;
        for (position, instruction) in code.instructions.iter().enumerate() {
            cancel.check()?;
            let Some(end_va) = instruction.checked_end() else {
                continue;
            };
            let overlaps = instruction.address < furthest_end
                || code
                    .instructions
                    .get(position + 1)
                    .is_some_and(|next| next.address < end_va);
            furthest_end = furthest_end.max(end_va);
            if overlaps {
                continue;
            }
            let Some(rva) = index.rva(instruction.address) else {
                continue;
            };
            let targets = [
                (ReferenceKind::Data, instruction.data_target),
                (
                    ReferenceKind::ControlFlow,
                    instruction.target.filter(|_| {
                        instruction.is_direct_near_call || instruction.is_direct_near_jump
                    }),
                ),
            ];
            while let Some(range) = ranges.next_if(|range| range.start_rva <= rva) {
                if range.end_rva > rva {
                    active.insert((range.end_rva, range.start_rva));
                }
            }
            while active.first().is_some_and(|&(end, _)| end <= rva) {
                active.pop_first();
            }
            let function_rva = match active.len() {
                0 => owners[position].unique().and_then(|va| index.rva(va)),
                1 => active.first().and_then(|&(end, start)| {
                    (rva.checked_add(instruction.size)? <= end).then_some(start)
                }),
                _ => None,
            };
            let size = instruction.size as usize;
            let Some(file_offset) = pe::codeview::mapped_offset(raw, pe, rva, size) else {
                continue;
            };
            if raw.get(file_offset..file_offset + size) != Some(instruction.bytes.as_slice()) {
                continue;
            }
            let source = Span {
                rva: Some(rva),
                file_offset,
                size,
            };
            index.sites.push(Site {
                instruction,
                function_rva,
                source,
            });
            for (kind, target) in targets {
                let Some(target_rva) = target.and_then(|va| index.rva(va)) else {
                    continue;
                };
                let Some(target_file_offset) = pe::codeview::mapped_offset(raw, pe, target_rva, 1)
                else {
                    continue;
                };
                index.by_offset.push(Reference {
                    instruction: source,
                    function_rva,
                    target_rva,
                    target_file_offset,
                    kind,
                });
            }
        }
        index.by_offset.sort_unstable_by_key(|reference| {
            (
                reference.target_file_offset,
                reference.instruction.rva,
                reference.kind as u8,
            )
        });
        Ok(index)
    }

    fn rva(&self, va: u64) -> Option<u32> {
        u32::try_from(va.checked_sub(self.pe.image_base)?).ok()
    }

    pub(crate) fn span(&self, range: Range<usize>) -> Span {
        let file_offset = range.start;
        let size = range.len();
        let header_end = self.pe.size_of_headers as usize;
        let mut overlapping_sections = self.pe.sections.iter().filter(|section| {
            let start = section.raw_ptr as usize;
            let end = start.saturating_add(section.raw_size as usize);
            section.raw_size != 0 && range.start < end && start < range.end
        });
        let first = overlapping_sections.next();
        let candidate = match first {
            None if range.end <= header_end => u32::try_from(range.start).ok(),
            Some(section) if range.start >= header_end && overlapping_sections.next().is_none() => {
                let start = section.raw_ptr as usize;
                let end = start.saturating_add(section.raw_size as usize);
                if start <= range.start && range.end <= end {
                    u32::try_from(range.start - start)
                        .ok()
                        .and_then(|delta| section.vaddr.checked_add(delta))
                } else {
                    None
                }
            }
            _ => None,
        };
        let rva = candidate.filter(|&rva| {
            pe::codeview::mapped_offset(self.raw, self.pe, rva, size) == Some(file_offset)
        });
        Span {
            rva,
            file_offset,
            size,
        }
    }

    pub(crate) fn references(&self, range: Range<usize>) -> References {
        let start = self
            .by_offset
            .partition_point(|reference| reference.target_file_offset < range.start);
        let end = start
            + self.by_offset[start..]
                .partition_point(|reference| reference.target_file_offset < range.end);
        References {
            reference_count: end - start,
            references: self.by_offset[start..end.min(start + MAX_REFERENCES_PER_HIT)].to_vec(),
        }
    }

    #[cfg(feature = "yara-rules")]
    pub(super) fn locate_pattern(&self, range: Range<usize>) -> (Span, Option<&str>, Option<u32>) {
        if range.is_empty() {
            return (
                Span {
                    rva: None,
                    file_offset: range.start,
                    size: 0,
                },
                None,
                None,
            );
        }
        let span = self.span(range.clone());
        let Some(rva) = span.rva else {
            return (span, None, None);
        };
        let section = self.pe.sections.iter().find(|section| {
            let start = section.raw_ptr as usize;
            let end = start.saturating_add(section.raw_size as usize);
            range.start >= self.pe.size_of_headers as usize
                && range.start >= start
                && range.end <= end
        });
        let function = self.pattern_function(rva, span.size);
        (span, section.map(|section| section.name.as_str()), function)
    }

    #[cfg(feature = "yara-rules")]
    fn pattern_function(&self, rva: u32, size: usize) -> Option<u32> {
        let end = u64::from(rva) + u64::try_from(size).ok()?;
        let site_end = |site: &Site<'_>| {
            u64::from(site.source.rva.unwrap_or_default()) + site.source.size as u64
        };
        let first = self
            .sites
            .partition_point(|site| site_end(site) <= u64::from(rva));
        let owner = self.sites.get(first)?.function_rva?;
        let mut covered = u64::from(rva);
        for site in &self.sites[first..] {
            if u64::from(site.source.rva?) > covered || site.function_rva != Some(owner) {
                break;
            }
            covered = site_end(site);
            if covered >= end {
                return Some(owner);
            }
        }
        None
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Owner {
    #[default]
    Unseen,
    Unique(u64),
    Shared,
}

impl Owner {
    fn unique(self) -> Option<u64> {
        match self {
            Self::Unique(va) => Some(va),
            _ => None,
        }
    }
}

fn function_owners(code: &CodeScan, cancel: Cancellation<'_>) -> Result<Vec<Owner>, Cancelled> {
    let instructions = &code.instructions;
    let mut owners = vec![Owner::Unseen; instructions.len()];
    let mut roots = vec![false; instructions.len()];
    let mut pending = VecDeque::new();
    let index = |va| {
        instructions
            .binary_search_by_key(&va, |instruction| instruction.address)
            .ok()
    };
    for &va in &code.entries {
        cancel.check()?;
        if let Some(index) = index(va) {
            roots[index] = true;
            owners[index] = Owner::Unique(va);
            pending.push_back(index);
        }
    }
    while let Some(current) = pending.pop_front() {
        cancel.check()?;
        let instruction = &instructions[current];
        let jump = instruction
            .target
            .filter(|_| instruction.is_direct_near_jump);
        let next = if instruction.is_jmp || instruction.is_ret {
            None
        } else {
            instruction.checked_end()
        };
        for target in [jump, next].into_iter().flatten().filter_map(index) {
            if roots[target] {
                continue;
            }
            let prior = owners[target];
            let owner = match prior {
                Owner::Unseen => owners[current],
                existing if existing == owners[current] => existing,
                _ => Owner::Shared,
            };
            if prior != owner {
                owners[target] = owner;
                pending.push_back(target);
            }
        }
    }
    Ok(owners)
}
