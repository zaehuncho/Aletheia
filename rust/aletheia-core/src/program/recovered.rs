use super::*;
use crate::recovered::{Machine, Snapshot, imports::Status};

pub(super) fn load<'a>(
    snapshot: &'a Snapshot,
    cancel: Cancellation<'_>,
) -> Result<Program<'a>, LoadError> {
    cancel.check()?;
    let metadata = snapshot.metadata();
    let manifest = &metadata.manifest;
    let arch = match manifest.machine {
        Machine::X86 => ArchId::X86_32,
        Machine::X64 => ArchId::X86_64,
    };
    let mut ranges = Vec::new();
    for (index, mapping) in manifest.mappings.iter().enumerate() {
        cancel.check()?;
        let file = if let Some(backing) = mapping.payload {
            let offset = metadata
                .payload_file_offset
                .checked_add(backing.offset as usize)
                .ok_or(LoadError::Mapping("capture offset overflows"))?;
            let end = offset
                .checked_add(backing.byte_len as usize)
                .ok_or(LoadError::Mapping("capture size overflows"))?;
            let bytes = snapshot
                .captured_file_bytes(offset..end)
                .ok_or(LoadError::Mapping("capture has unavailable backing"))?;
            Some((mapping.base_va, offset as u64, bytes))
        } else {
            None
        };
        Segment {
            va: mapping.base_va,
            size: mapping.memory_size,
            perms: Permissions {
                read: mapping.readable,
                write: mapping.writable,
                execute: mapping.executable,
            },
            origin: Origin::Recovered {
                sha256: metadata.sha256.clone(),
                mapping: index,
            },
        }
        .append(&mut ranges, file, Backing::Unavailable)?;
    }
    let image_base = manifest
        .mappings
        .iter()
        .map(|mapping| mapping.base_va)
        .min()
        .ok_or(LoadError::Mapping("capture has no mappings"))?;
    let mut program = Program::new(
        metadata.sha256.clone(),
        Format::Recovered,
        arch,
        ByteOrder::Little,
        image_base,
        ranges,
    )?;
    let va = manifest.entry_va;
    if !program.valid_entry(va) {
        return Err(LoadError::Entry(va));
    }
    program.entry = Some(va);
    program.seeds.push(FunctionSeed {
        va,
        sources: vec![SeedSource::Entry],
    });
    if metadata.partial_mappings {
        program
            .diagnostics
            .push("Some mapped bytes were unavailable in the capture.".into());
    }
    program
        .bindings
        .extend(manifest.imports.entries.iter().map(|entry| ImportBinding {
            slot_va: entry.slot_va,
            library: entry.library.clone(),
            symbol: entry.symbol.clone(),
            target_va: entry.target_va,
            source: BindingSource::Capture,
        }));
    for entry in &metadata.reconstructed_imports {
        cancel.check()?;
        if entry.status == Status::ExactExport
            && let Some(library) = &entry.module
        {
            let symbol = entry
                .symbol
                .clone()
                .or_else(|| entry.ordinal.map(|ordinal| format!("#{ordinal}")));
            let Some(symbol) = symbol else { continue };
            let target_va = entry
                .observed_target
                .as_deref()
                .and_then(|text| u64::from_str_radix(text.trim_start_matches("0x"), 16).ok());
            program.bindings.push(ImportBinding {
                slot_va: entry.slot_va,
                library: library.clone(),
                symbol,
                target_va,
                source: BindingSource::Reconstructed,
            });
        }
    }
    program
        .bindings
        .sort_unstable_by_key(|entry| (entry.slot_va, entry.source));
    Ok(program)
}
