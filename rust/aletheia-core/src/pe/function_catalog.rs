//! Bounded discovery of function candidates from file-backed PE metadata.

use super::{PeInfo, X64FunctionTable, image::Image, u32_le};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const MAX_EXPORTS: usize = 32_768;
const MAX_TLS_CALLBACKS: usize = 4_096;
const MAX_GUARD_CF_ENTRIES: usize = 65_536;
const GUARD_CF_TABLE_PRESENT: u32 = 0x400;
const GUARD_FID_SUPPRESSED: u8 = 0x01;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FunctionSource {
    Entry,
    Export,
    TlsCallback,
    GuardCf,
    ExceptionRange,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionCandidate {
    pub rva: u32,
    pub sources: Vec<FunctionSource>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FunctionCatalog {
    pub candidates: Vec<FunctionCandidate>,
    pub warnings: Vec<String>,
}

impl<'a> Image<'a> {
    fn exports(&self, warnings: &mut Vec<String>, mut add: impl FnMut(u32, FunctionSource)) {
        let Some((directory, size)) = self.directory(0) else {
            return;
        };
        let Some(header) = self.header(directory, size, 40) else {
            warnings.push("The export directory header has invalid size or file backing.".into());
            return;
        };
        let count = u32_le(header, 20) as usize;
        let rva = u32_le(header, 28);
        for record in self.counted_records(
            rva,
            count as u64,
            4,
            MAX_EXPORTS,
            "Export address table",
            warnings,
        ) {
            let target = u32_le(record, 0);
            let inside_directory = target >= directory && ((target - directory) as usize) < size;
            // Forwarder strings and exported data do not seed code traversal.
            if !inside_directory && self.executable(target) {
                add(target, FunctionSource::Export);
            }
        }
    }

    fn tls_callbacks(&self, warnings: &mut Vec<String>, mut add: impl FnMut(u32, FunctionSource)) {
        let Some((directory, size)) = self.directory(9) else {
            return;
        };
        let Some(header) = self.header(directory, size, 4 * self.pointer_size + 8) else {
            warnings.push("The TLS directory header has invalid size or file backing.".into());
            return;
        };
        let address = self.pointer(header, 3 * self.pointer_size);
        if address == 0 {
            return;
        }
        let Some(table) = self
            .va_to_rva(address)
            .and_then(|rva| self.backed_region(rva, self.pointer_size))
        else {
            warnings.push("The TLS callback array is outside file-backed image data.".into());
            return;
        };
        let mut terminated = false;
        let mut invalid = 0;
        for record in table
            .chunks_exact(self.pointer_size)
            .take(MAX_TLS_CALLBACKS)
        {
            let callback = self.pointer(record, 0);
            if callback == 0 {
                terminated = true;
                break;
            }
            match self.va_to_rva(callback).filter(|&rva| self.executable(rva)) {
                Some(rva) => add(rva, FunctionSource::TlsCallback),
                None => invalid += 1,
            }
        }
        if !terminated {
            warnings.push(format!("The TLS callback array has no terminator within its file backing or the {MAX_TLS_CALLBACKS}-record limit."));
        }
        if invalid != 0 {
            warnings.push(format!(
                "Skipped {invalid} TLS callbacks outside file-backed executable code."
            ));
        }
    }

    fn guard_cf(&self, warnings: &mut Vec<String>, mut add: impl FnMut(u32, FunctionSource)) {
        let Some((directory, size)) = self.directory(10) else {
            return;
        };
        let Some(size_field) = self.header(directory, size, 4) else {
            warnings.push("The load configuration header has invalid size or file backing.".into());
            return;
        };
        let structure_size = u32_le(size_field, 0) as usize;
        let table_offset = if self.pointer_size == 8 { 128 } else { 80 };
        let flags_offset = table_offset + 2 * self.pointer_size;
        if structure_size < flags_offset + 4 {
            return; // Older load configuration layouts predate Guard CF.
        }
        let Some(header) = self.header(directory, size, flags_offset + 4) else {
            warnings.push("The load configuration is truncated before its Guard CF fields.".into());
            return;
        };
        let flags = u32_le(header, flags_offset);
        if flags & GUARD_CF_TABLE_PRESENT == 0 {
            return;
        }
        let count = self.pointer(header, table_offset + self.pointer_size);
        let table = self
            .va_to_rva(self.pointer(header, table_offset))
            .unwrap_or(0);
        let stride = 4 + (flags >> 28) as usize;
        let mut previous = 0;
        let mut unsorted = false;
        let mut invalid = 0;
        for record in self.counted_records(
            table,
            count,
            stride,
            MAX_GUARD_CF_ENTRIES,
            "Guard CF function table",
            warnings,
        ) {
            let target = u32_le(record, 0);
            unsorted |= target < previous;
            previous = target;
            if record
                .get(4)
                .is_some_and(|flags| flags & GUARD_FID_SUPPRESSED != 0)
            {
                continue;
            }
            if self.executable(target) {
                add(target, FunctionSource::GuardCf);
            } else {
                invalid += 1;
            }
        }
        if unsorted {
            warnings.push("The Guard CF function records are out of RVA order.".into());
        }
        if invalid != 0 {
            warnings.push(format!(
                "Skipped {invalid} Guard CF targets outside file-backed executable code."
            ));
        }
    }

    fn counted_records(
        &self,
        rva: u32,
        count: u64,
        stride: usize,
        limit: usize,
        name: &str,
        warnings: &mut Vec<String>,
    ) -> impl Iterator<Item = &'a [u8]> {
        let requested = count.min(limit as u64) as usize;
        let backed = if requested == 0 {
            &[][..]
        } else {
            self.backed_region(rva, stride).unwrap_or(&[])
        };
        let available = backed.len() / stride;
        if available < requested {
            warnings.push(format!(
                "{name} is truncated or unmapped. Read {available} of {count} declared records."
            ));
        } else if count > limit as u64 {
            warnings.push(format!("{name} scan stopped at {limit} records."));
        }
        backed.chunks_exact(stride).take(requested)
    }
}

pub(crate) fn discover(bytes: &[u8], pe: &PeInfo, unwind: &X64FunctionTable) -> FunctionCatalog {
    let Some(image) = Image::new(bytes, pe).filter(|image| {
        matches!(
            (pe.machine, image.pointer_size),
            (0x14c, 4) | (0x8664 | 0xaa64, 8)
        )
    }) else {
        return FunctionCatalog::default();
    };
    let mut candidates = BTreeMap::<u32, Vec<FunctionSource>>::new();
    let mut warnings = unwind.warnings.clone();
    let mut add = |rva, source| {
        if pe.machine == 0xaa64 && !u32::is_multiple_of(rva, 4) {
            return;
        }
        let sources = candidates.entry(rva).or_default();
        if !sources.contains(&source) {
            sources.push(source);
        }
    };
    if image.executable(pe.entry_rva) {
        add(pe.entry_rva, FunctionSource::Entry);
    }
    image.exports(&mut warnings, &mut add);
    image.tls_callbacks(&mut warnings, &mut add);
    image.guard_cf(&mut warnings, &mut add);
    for range in &unwind.ranges {
        if image.executable(range.start_rva) {
            add(range.start_rva, FunctionSource::ExceptionRange);
        }
    }
    let candidates = candidates
        .into_iter()
        .map(|(rva, sources)| FunctionCandidate { rva, sources })
        .collect();
    FunctionCatalog {
        candidates,
        warnings,
    }
}
