use super::*;
use crate::pe::{
    function_catalog::FunctionSource,
    metadata::{ExportKind, ImportSymbol},
};

pub(super) fn load<'a>(
    snapshot: &'a AnalysisSnapshot,
    cancel: Cancellation<'_>,
) -> Result<Program<'a>, LoadError> {
    cancel.check()?;
    let pe = &snapshot.pe;
    if !pe.ok {
        return Err(LoadError::Pe(pe.error.clone().unwrap_or_default()));
    }
    let arch = match pe.machine {
        0x014c => ArchId::X86_32,
        0x8664 => ArchId::X86_64,
        0xaa64 => ArchId::Aarch64,
        _ => return Err(LoadError::Architecture),
    };
    let mut ranges = Vec::new();
    let header_bytes = (pe.size_of_headers as usize).min(snapshot.byte_len());
    let header = snapshot
        .file_bytes(0..header_bytes)
        .ok_or(LoadError::Mapping("PE headers exceed the input"))?;
    Segment {
        va: pe.image_base,
        size: u64::from(pe.size_of_headers),
        perms: Permissions {
            read: true,
            write: false,
            execute: false,
        },
        origin: Origin::PeHeaders,
    }
    .append(
        &mut ranges,
        Some((pe.image_base, 0, header)),
        Backing::Unavailable,
    )?;
    for (index, section) in pe.sections.iter().enumerate() {
        cancel.check()?;
        let va = pe
            .image_base
            .checked_add(u64::from(section.vaddr))
            .ok_or(LoadError::Mapping("PE section VA overflows"))?;
        let backing = if section.raw_size == 0 {
            None
        } else {
            let start = section.raw_ptr as usize;
            let end = start
                .checked_add(section.raw_size as usize)
                .ok_or(LoadError::Mapping("PE section file span overflows"))?;
            let bytes = snapshot
                .file_bytes(start..end)
                .ok_or(LoadError::Mapping("PE section exceeds the input"))?;
            Some((va, u64::from(section.raw_ptr), bytes))
        };
        Segment {
            va,
            size: u64::from(section.vsize.max(section.raw_size)),
            perms: Permissions {
                read: section.readable,
                write: section.writable,
                execute: section.executable,
            },
            origin: Origin::PeSection(index),
        }
        .append(&mut ranges, backing, Backing::ZeroFilled)?;
    }
    let mut program = Program::new(
        snapshot.sha256(cancel)?.to_owned(),
        Format::Pe,
        arch,
        ByteOrder::Little,
        pe.image_base,
        ranges,
    )?;
    if header_bytes as u64 != u64::from(pe.size_of_headers) {
        program
            .diagnostics
            .push("PE headers extend beyond the file.".into());
    }
    if pe.entry_rva != 0 {
        let va = pe
            .image_base
            .checked_add(u64::from(pe.entry_rva))
            .ok_or(LoadError::Mapping("PE entry VA overflows"))?;
        if program.valid_entry(va) {
            program.entry = Some(va);
        } else {
            program.diagnostics.push(format!(
                "PE entry {va:#x} lacks executable instruction backing."
            ));
        }
    }
    for candidate in &snapshot.function_catalog.candidates {
        cancel.check()?;
        let Some(va) = pe.image_base.checked_add(u64::from(candidate.rva)) else {
            continue;
        };
        if program.valid_entry(va) {
            program.seeds.push(FunctionSeed {
                va,
                sources: candidate
                    .sources
                    .iter()
                    .map(|&item| seed_source(item))
                    .collect(),
            });
        }
    }
    program
        .diagnostics
        .extend(snapshot.function_catalog.warnings.iter().cloned());
    program
        .diagnostics
        .extend(snapshot.x64_function_table.warnings.iter().cloned());
    for range in &snapshot.x64_function_table.ranges {
        cancel.check()?;
        let start = pe.image_base.checked_add(u64::from(range.start_rva));
        let end = pe.image_base.checked_add(u64::from(range.end_rva));
        if let (Some(start), Some(end)) = (start, end) {
            program.unwind.push(UnwindRange { start, end });
        }
    }
    load_linkage(&mut program, snapshot, cancel)?;
    Ok(program)
}

fn seed_source(source: FunctionSource) -> SeedSource {
    match source {
        FunctionSource::Entry => SeedSource::Entry,
        FunctionSource::Export => SeedSource::Export,
        FunctionSource::TlsCallback => SeedSource::TlsCallback,
        FunctionSource::GuardCf => SeedSource::GuardCf,
        FunctionSource::ExceptionRange => SeedSource::Unwind,
    }
}

fn load_linkage(
    program: &mut Program<'_>,
    snapshot: &AnalysisSnapshot,
    cancel: Cancellation<'_>,
) -> Result<(), Cancelled> {
    let metadata = snapshot.pe_metadata(cancel)?;
    program.diagnostics.extend(metadata.warnings);
    if let Some(exports) = metadata.exports {
        for entry in exports.entries {
            cancel.check()?;
            let Some(va) = program.image_base.checked_add(u64::from(entry.target_rva)) else {
                continue;
            };
            let target = match entry.kind {
                ExportKind::Code => ExportTarget::Code(va),
                ExportKind::Data => ExportTarget::Data(va),
                ExportKind::Forwarder => ExportTarget::Forwarder(entry.forwarder),
                ExportKind::Unbacked => ExportTarget::Unbacked(va),
            };
            let names: Vec<_> = entry.names.into_iter().map(|name| name.text).collect();
            if matches!(target, ExportTarget::Code(_) | ExportTarget::Data(_)) {
                program.symbols.extend(names.iter().map(|name| Symbol {
                    name: name.clone(),
                    va,
                }));
            }
            program.exports.push(Export {
                names,
                ordinal: Some(entry.ordinal),
                target,
            });
        }
    }
    if let Some(imports) = metadata.import_fingerprint {
        for module in imports.modules {
            for entry in module.entries {
                cancel.check()?;
                add_import(
                    program,
                    entry.slot_rva,
                    &module.library,
                    entry.symbol,
                    BindingSource::ImportTable,
                );
            }
        }
    }
    for module in metadata.delay_imports {
        for entry in module.entries {
            cancel.check()?;
            add_import(
                program,
                entry.slot.and_then(|slot| slot.rva),
                &module.library,
                entry.symbol,
                BindingSource::DelayImport,
            );
        }
    }
    program
        .bindings
        .sort_by_key(|entry| (entry.slot_va, entry.source));
    Ok(())
}

fn add_import(
    program: &mut Program<'_>,
    rva: Option<u32>,
    library: &str,
    symbol: ImportSymbol,
    source: BindingSource,
) {
    let Some(slot_va) = rva.and_then(|rva| program.image_base.checked_add(u64::from(rva))) else {
        return;
    };
    if program
        .map
        .bytes(slot_va, usize::from(program.arch.address_bytes()))
        .is_none()
    {
        return;
    }
    let symbol = match symbol {
        ImportSymbol::Name { text, .. } => text,
        ImportSymbol::Ordinal { ordinal } => format!("#{ordinal}"),
    };
    program.bindings.push(ImportBinding {
        slot_va,
        library: library.into(),
        symbol,
        target_va: None,
        source,
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_pe_builder::{CODE, PeBuilder};

    #[test]
    fn executable_regions_match_the_interactive_pe_ranges_and_walk() {
        for mut builder in [PeBuilder::pe32(), PeBuilder::pe32_plus()] {
            let start = builder.section(".text", &[0xb8, 42, 0, 0, 0, 0xc3], CODE);
            builder.section(".extra", &[0xc3], CODE);
            builder.entry(start, 0);
            let snapshot = AnalysisSnapshot::from_bytes(builder.build().bytes);
            let program = load(&snapshot, Cancellation::NEVER).unwrap();
            let (existing, warnings) = snapshot.mapped_regions(0, usize::MAX).unwrap();
            assert!(warnings.is_empty());
            assert_eq!(
                existing
                    .iter()
                    .map(|region| (region.base, region.bytes))
                    .collect::<Vec<_>>(),
                program
                    .map
                    .code_regions()
                    .iter()
                    .map(|region| (region.base, region.bytes))
                    .collect::<Vec<_>>()
            );
            let entry = program.entry.unwrap();
            let limit = DisassemblyLimits {
                follow_calls: false,
                ..DisassemblyLimits::default()
            };
            let decoded = program
                .disassemble(&[entry], limit, Cancellation::NEVER)
                .unwrap();
            let existing = snapshot.disassemble_function(entry, 64).unwrap();
            assert_eq!(
                serde_json::to_value(decoded.instructions).unwrap(),
                serde_json::to_value(existing.instructions).unwrap()
            );
        }
    }
}
