//! Loader write exclusions for small file-backed constant tables.

use super::{Image, tables};
use crate::cancellation::{Cancellation, Cancelled};
use crate::pe::{ImportRecord, PeInfo, loader_owned_pointer_range, visit_imports};
use std::collections::BTreeSet;
use std::ops::Range;

/// Check that a Win64 image retains the table's file bytes after loading.
/// The caller verifies its mapped, read-only backing and the code that reads it.
pub(crate) fn has_stable_win64_data(
    bytes: &[u8],
    pe: &PeInfo,
    table: Range<u64>,
    cancel: Cancellation<'_>,
) -> Result<bool, Cancelled> {
    let Some(image) = Image::new(bytes, pe) else {
        return Ok(false);
    };
    if pe.machine != 0x8664
        || image.pointer_size != 8
        || [7, 8, 13, 14, 15]
            .into_iter()
            .any(|id| image.directory(id).is_some())
    {
        return Ok(false);
    }
    let Some(iat) = loader_owned_pointer_range(bytes, pe) else {
        return Ok(false);
    };
    let code = pe.sections.iter().filter(|s| s.executable).map(|s| {
        let start = u64::from(s.vaddr);
        start..start + u64::from(s.vsize.max(s.raw_size))
    });
    let mut ranges = LoaderRanges {
        control: std::iter::once(0..u64::from(pe.size_of_headers))
            .chain(code)
            .collect(),
        required_rebase: BTreeSet::new(),
        rebase_fields: BTreeSet::new(),
        writes: Vec::new(),
    };
    if !iat.is_empty() {
        ranges.writes.push(iat);
    }
    if let Some((rva, size)) = image.directory(1) {
        let Ok(size32) = u32::try_from(size) else {
            return Ok(false);
        };
        let mut lookup: Option<Range<u64>> = None;
        let walk = visit_imports(
            bytes,
            &pe.sections,
            pe.size_of_headers,
            (rva, size32),
            true,
            cancel,
            |record| {
                let at = match record {
                    ImportRecord::Thunk { lookup_rva, .. }
                    | ImportRecord::LookupEnd(lookup_rva) => u64::from(lookup_rva),
                    ImportRecord::Library { .. } => return,
                };
                lookup = Some(match lookup.take() {
                    Some(previous) => previous.start.min(at)..previous.end.max(at + 8),
                    None => at..at + 8,
                });
            },
        )?;
        if walk.descriptor_terminator.is_none()
            || walk.incomplete_lookups != 0
            || image.span(rva, size).is_none()
        {
            return Ok(false);
        }
        ranges
            .control
            .push(u64::from(rva)..u64::from(rva) + size as u64);
        ranges.control.extend(lookup);
    }
    if let Some((rva, size)) = image.directory(5) {
        if image.span(rva, size).is_none() {
            return Ok(false);
        }
        ranges
            .control
            .push(u64::from(rva)..u64::from(rva) + size as u64);
    }
    if let Some((rva, _)) = image.directory(9) {
        let mut warnings = Vec::new();
        let Some(tls) = tables::tls(&image, &mut warnings, cancel)? else {
            return Ok(false);
        };
        if !warnings.is_empty() || !tls.callbacks.is_empty() {
            return Ok(false);
        }
        let header = &bytes[tls.header.file_offset..tls.header.file_offset + tls.header.size];
        ranges.control.push(u64::from(rva)..u64::from(rva) + 40);
        for offset in [0, 8, 16, 24] {
            ranges.pointer_field(rva, offset, image.pointer(header, offset), true);
        }
        let callbacks = image.pointer(header, 24);
        if callbacks != 0 {
            let Some(slot) = image.va_to_rva(callbacks).map(u64::from) else {
                return Ok(false);
            };
            // Protect the NULL entry already verified by the directory walk.
            ranges.control.push(slot..slot + 8);
        }
        if let Some(index) = tls.index_rva.map(u64::from) {
            ranges.writes.push(index..index + 4);
        }
    }
    if let Some((rva, size)) = image.directory(10)
        && ranges.load_config(&image, rva, size).is_none()
    {
        return Ok(false);
    }

    ranges.control.sort_by_key(|r| r.start);
    if ranges
        .control
        .windows(2)
        .any(|pair| overlaps(&pair[0], &pair[1]))
        || ranges.writes.iter().any(|write| {
            overlaps(write, &table) || ranges.control.iter().any(|read| overlaps(write, read))
        })
    {
        return Ok(false);
    }
    let mut warnings = Vec::new();
    let relocations = tables::relocations(&image, &mut warnings, cancel)?;
    if !warnings.is_empty() {
        return Ok(false);
    }
    let has_relocs = image.directory(5).is_some();
    for reloc in relocations {
        cancel.check()?;
        let start = u64::from(reloc.target_rva);
        // The metadata rules below apply to complete Win64 address fields.
        if reloc.type_id != 10 {
            return Ok(false);
        }
        let write = start..start + 8;
        if overlaps(&write, &table)
            || ranges.control.iter().any(|read| overlaps(&write, read))
                && !ranges.rebase_fields.remove(&start)
        {
            return Ok(false);
        }
        ranges.required_rebase.remove(&start);
    }
    Ok(!has_relocs || ranges.required_rebase.is_empty())
}

struct LoaderRanges {
    control: Vec<Range<u64>>,
    required_rebase: BTreeSet<u64>,
    rebase_fields: BTreeSet<u64>,
    writes: Vec<Range<u64>>,
}

impl LoaderRanges {
    fn pointer_field(&mut self, rva: u32, offset: usize, value: u64, required: bool) {
        if value != 0 {
            let field = u64::from(rva) + offset as u64;
            self.rebase_fields.insert(field);
            if required {
                self.required_rebase.insert(field);
            }
        }
    }

    fn load_config(&mut self, image: &Image<'_>, rva: u32, size: usize) -> Option<()> {
        let (data, _) = image.read(rva, size)?;
        let declared = u32::from_le_bytes(data.get(..4)?.try_into().ok()?) as usize;
        // IMAGE_LOAD_CONFIG_DIRECTORY64 through GuardMemcpyFunctionPointer
        // (Windows SDK 10.0.26100). A later layout may add loader writes.
        if !(20..=320).contains(&declared) {
            return None;
        }
        let data = data.get(..declared)?;
        let optional = |at, width| {
            if at >= data.len() {
                Some(&data[0..0])
            } else {
                data.get(at..at + width)
            }
        };
        // Lock-prefix patching, dynamic relocations, hybrid images, hotpatches
        // and enclave metadata are outside this ordinary x64 loader proof.
        for (offset, width) in [(40, 8), (192, 8), (200, 8), (224, 6), (240, 4), (248, 8)] {
            if optional(offset, width)?.iter().any(|&byte| byte != 0) {
                return None;
            }
        }
        self.control
            .push(u64::from(rva)..u64::from(rva) + declared as u64);
        // Includes the security cookie, CFG slots and their later extensions.
        // https://learn.microsoft.com/en-us/windows/win32/secbp/pe-metadata
        let slots = [88, 112, 120, 216, 232, 280, 288, 296, 304, 312];
        for offset in slots {
            let field = optional(offset, 8)?;
            if !field.is_empty() {
                let va = image.pointer(field, 0);
                if va != 0 {
                    let start = u64::from(image.va_to_rva(va)?);
                    let end = start + 8;
                    if end > u64::from(image.pe.size_of_image) {
                        return None;
                    }
                    self.writes.push(start..end);
                    self.pointer_field(rva, offset, va, true);
                }
            }
        }
        // Rebasing these configuration data pointers preserves their RVAs.
        for offset in [80, 96, 128, 160, 176, 208, 256, 264] {
            let field = optional(offset, 8)?;
            if !field.is_empty() {
                self.pointer_field(rva, offset, image.pointer(field, 0), false);
            }
        }
        Some(())
    }
}

fn overlaps(a: &Range<u64>, b: &Range<u64>) -> bool {
    !a.is_empty() && !b.is_empty() && a.start < b.end && b.start < a.end
}
