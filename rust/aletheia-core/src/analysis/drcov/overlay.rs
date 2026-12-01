use super::super::{AnalysisSnapshot, DisasmView};
use super::{Coverage, Module};
use crate::cancellation::{Cancellation, Cancelled};
use crate::pe::codeview::mapped_offset;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

const MAX_UNMATCHED_DETAILS: usize = 256;

#[derive(Debug, thiserror::Error)]
pub enum OverlayError {
    #[error(transparent)]
    Cancelled(#[from] Cancelled),
    #[error(transparent)]
    Coverage(#[from] super::Error),
    #[error("drcov overlays require an original Windows x86 or x64 PE with a valid image range")]
    UnsupportedImage,
    #[error("drcov module ID {0} is absent or identifies a segment instead of a containing module")]
    InvalidModule(u16),
    #[error("selected drcov module disagrees with the PE {0}")]
    ModuleMismatch(&'static str),
    #[error("decoded block at {0:#x} has no matching file-backed span")]
    UnbackedBlock(u64),
}

/// An overlay for the decoded function. The module is selected by the
/// analyst and checked against the log's available PE metadata.
#[derive(Debug, Serialize)]
pub struct Overlay {
    pub coverage_sha256: String,
    pub sample_sha256: String,
    pub log_version: u8,
    pub module_table_version: u8,
    pub module_id: u16,
    pub reported_module_path: String,
    pub recorded_image_base: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reported_preferred_base: Option<u64>,
    pub matched_pe_fields: Vec<&'static str>,
    pub static_traversal_complete: bool,
    pub total_records: usize,
    pub unknown_module_records: usize,
    pub other_module_records: usize,
    pub outside_view_records: usize,
    pub unmatched_record_count: usize,
    pub unmatched_records: Vec<UnmatchedBlock>,
    pub executed_blocks: Vec<ExecutedBlock>,
}

#[derive(Debug, Serialize)]
pub struct ExecutedBlock {
    pub rva: u32,
    pub start_va: u64,
    pub end_va: u64,
    pub file_offset: usize,
    /// Matching entries in this log, including repeats.
    pub records: usize,
}

#[derive(Debug, Serialize)]
pub struct UnmatchedBlock {
    pub rva: u32,
    pub bytes: u16,
    pub static_block_start: u64,
    pub static_block_end: u64,
    pub reason: MatchFailure,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchFailure {
    InteriorStart,
    DifferentLength,
}

pub(crate) fn build(
    snapshot: &AnalysisSnapshot,
    view: &DisasmView,
    bytes: &[u8],
    module_id: u16,
    cancel: Cancellation<'_>,
) -> Result<Overlay, OverlayError> {
    let coverage = Coverage::parse(bytes, cancel)?;
    let module = coverage
        .modules()
        .get(usize::from(module_id))
        .filter(|module| module.containing_id == module_id)
        .ok_or(OverlayError::InvalidModule(module_id))?;
    let (base, image_end, matched_pe_fields) = match_module(snapshot, &coverage, module)?;
    let mut blocks: BTreeMap<_, _> = view
        .blocks
        .iter()
        .filter(|block| block.start >= base && block.end <= image_end)
        .map(|block| (block.start, (block.end, 0)))
        .collect();
    let mut other_module_records = 0;
    let mut outside_view_records = 0;
    let mut unmatched_record_count = 0;
    let mut unmatched_records = Vec::new();
    for (index, record) in coverage.blocks().enumerate() {
        if index % 4096 == 0 {
            cancel.check()?;
        }
        if record.module_id != module_id {
            other_module_records += 1;
            continue;
        }
        let start = base + u64::from(record.rva);
        let Some((&block_start, (block_end, seen))) = blocks.range_mut(..=start).next_back() else {
            outside_view_records += 1;
            continue;
        };
        if start >= *block_end {
            outside_view_records += 1;
            continue;
        }
        if start == block_start && u64::from(record.byte_len) == *block_end - block_start {
            *seen += 1;
            continue;
        }
        unmatched_record_count += 1;
        if unmatched_records.len() < MAX_UNMATCHED_DETAILS {
            unmatched_records.push(UnmatchedBlock {
                rva: record.rva,
                bytes: record.byte_len,
                static_block_start: block_start,
                static_block_end: *block_end,
                reason: if start == block_start {
                    MatchFailure::DifferentLength
                } else {
                    MatchFailure::InteriorStart
                },
            });
        }
    }
    let mut executed_blocks = Vec::new();
    for (start_va, (end_va, records)) in blocks {
        if records == 0 {
            continue;
        }
        let rva = (start_va - base) as u32;
        let file_offset = mapped_offset(
            &snapshot.raw,
            &snapshot.pe,
            rva,
            (end_va - start_va) as usize,
        )
        .ok_or(OverlayError::UnbackedBlock(start_va))?;
        executed_blocks.push(ExecutedBlock {
            rva,
            start_va,
            end_va,
            file_offset,
            records,
        });
    }
    let mut digest = Sha256::new();
    for chunk in bytes.chunks(1024 * 1024) {
        cancel.check()?;
        digest.update(chunk);
    }
    Ok(Overlay {
        coverage_sha256: format!("{:x}", digest.finalize()),
        sample_sha256: snapshot.sha256(cancel)?.into(),
        log_version: coverage.version,
        module_table_version: coverage.module_table_version,
        module_id,
        reported_module_path: module.path.into(),
        recorded_image_base: module.start,
        reported_preferred_base: module.preferred_base,
        matched_pe_fields,
        static_traversal_complete: view.diagnostics.complete,
        total_records: coverage.record_count(),
        unknown_module_records: coverage.unknown_module_records(),
        other_module_records,
        outside_view_records,
        unmatched_record_count,
        unmatched_records,
        executed_blocks,
    })
}

fn match_module(
    snapshot: &AnalysisSnapshot,
    coverage: &Coverage<'_>,
    module: &Module<'_>,
) -> Result<(u64, u64, Vec<&'static str>), OverlayError> {
    let pe = &snapshot.pe;
    let base = pe.image_base;
    let image_end = base
        .checked_add(u64::from(pe.size_of_image))
        .filter(|end| *end > base && pe.ok && matches!(pe.machine, 0x14c | 0x8664))
        .ok_or(OverlayError::UnsupportedImage)?;
    let recorded_end = coverage
        .modules()
        .iter()
        .filter(|part| part.containing_id == module.id)
        .map(|part| part.end)
        .max()
        .unwrap_or(module.end);
    if recorded_end - module.start != u64::from(pe.size_of_image) {
        return Err(OverlayError::ModuleMismatch("SizeOfImage"));
    }
    let mut matched = vec!["size_of_image"];
    if module.entry != 0 {
        if module.entry.checked_sub(module.start) != Some(u64::from(pe.entry_rva)) {
            return Err(OverlayError::ModuleMismatch("entry RVA"));
        }
        matched.push("entry_rva");
    }
    if let Some(preferred) = module
        .preferred_base
        .filter(|base| *base != u64::MAX && *base != 0)
    {
        if preferred == base {
            matched.push("preferred_image_base");
        } else if preferred != module.start {
            return Err(OverlayError::ModuleMismatch("preferred image base"));
        }
        // DynamoRIO may report the relocated image base for the executable.
    }
    let raw = &snapshot.raw;
    let pe_offset = dword(raw, 0x3c).ok_or(OverlayError::UnsupportedImage)? as usize;
    for (reported, offset, field) in [
        (module.timestamp, 8, "timestamp"),
        (module.checksum, 88, "checksum"),
    ] {
        if let Some(value) = reported {
            let expected = pe_offset
                .checked_add(offset)
                .and_then(|field_offset| dword(raw, field_offset))
                .ok_or(OverlayError::UnsupportedImage)?;
            if value != expected {
                return Err(OverlayError::ModuleMismatch(field));
            }
            matched.push(field);
        }
    }
    Ok((base, image_end, matched))
}

fn dword(raw: &[u8], offset: usize) -> Option<u32> {
    let data = raw.get(offset..offset.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(data))
}
