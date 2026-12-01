use super::*;
use crate::image::ByteOrder;
use object::elf as spec;
use object::endian::Endianness;
use object::read::elf::{FileHeader, SectionHeader, SectionTable, Sym};
use object::read::{StringTable, SymbolIndex};
use std::mem::size_of;

pub(super) fn read<'a>(
    bytes: &'a [u8],
    image: &Image,
    inventory: &mut Inventory<'a>,
    cancel: Cancellation<'_>,
) -> Result<(), Error> {
    match image.address_bits() {
        32 => read_class::<spec::FileHeader32<Endianness>>(bytes, image, inventory, cancel),
        64 => read_class::<spec::FileHeader64<Endianness>>(bytes, image, inventory, cancel),
        _ => Err(Error::Unsupported(
            "ELF symbol reader requires a 32- or 64-bit image",
        )),
    }
}

fn read_class<'a, H: FileHeader<Endian = Endianness>>(
    bytes: &'a [u8],
    image: &Image,
    inventory: &mut Inventory<'a>,
    cancel: Cancellation<'_>,
) -> Result<(), Error> {
    let header = H::parse(bytes)?;
    let endian = header.endian()?;
    if u32::from(header.e_machine(endian)) != image.machine()
        || ByteOrder::from_big(header.is_big_endian()) != image.byte_order()
    {
        return Err(Error::Invalid(
            "ELF header disagrees with the selected image",
        ));
    }
    let headers = header.section_headers(endian, bytes)?;
    let sections = SectionTable::<H>::new(headers, StringTable::default());
    let mut symtab = None;
    let mut dynsym = None;
    for (index, section) in sections.enumerate() {
        cancel.check()?;
        let slot = match section.sh_type(endian) {
            spec::SHT_SYMTAB => &mut symtab,
            spec::SHT_DYNSYM => &mut dynsym,
            _ => continue,
        };
        if slot.is_some() {
            inventory.warn("Skipped a duplicate ELF symbol table of the same type.");
        } else {
            *slot = Some((index, section));
        }
    }
    for (source, item) in [(Source::ElfSymtab, symtab), (Source::ElfDynsym, dynsym)] {
        let Some((index, section)) = item else {
            continue;
        };
        let entry_size = size_of::<H::Sym>();
        let size: u64 = section.sh_size(endian).into();
        if section.sh_entsize(endian).into() != entry_size as u64
            || !size.is_multiple_of(entry_size as u64)
        {
            inventory.warn("Skipped an ELF symbol table with an invalid entry size.");
            continue;
        }
        let Ok(table) = sections.symbol_table_by_index(endian, bytes, index) else {
            inventory
                .warn("Skipped an ELF symbol table with invalid file backing or string table.");
            continue;
        };
        let strings = sections
            .section(table.string_section())
            .ok()
            .and_then(|section| section.data(endian, bytes).ok())
            .unwrap_or_default();
        let offset = section.sh_offset(endian).into();
        for (i, sym) in table.iter().enumerate().skip(1) {
            cancel.check()?;
            if !inventory.take_symbol() {
                break;
            }
            if sym.st_type() != spec::STT_FUNC || sym.is_undefined(endian) {
                continue;
            }
            let Some(section_index) = table
                .symbol_section(endian, sym, SymbolIndex(i))
                .ok()
                .flatten()
            else {
                inventory.warn("Skipped an ELF function symbol without a valid section.");
                continue;
            };
            let Ok(owner) = sections.section(section_index) else {
                inventory.warn("Skipped an ELF function symbol without a valid section.");
                continue;
            };
            let va = sym.st_value(endian).into();
            let size = sym.st_size(endian).into();
            let flags: u64 = owner.sh_flags(endian).into();
            let required = u64::from(spec::SHF_ALLOC | spec::SHF_EXECINSTR);
            let section_va = owner.sh_addr(endian).into();
            let section_file: u64 = owner.sh_offset(endian).into();
            let expected_file = va
                .checked_sub(section_va)
                .and_then(|delta| section_file.checked_add(delta));
            let mapped_file = executable_offset(image, va, size);
            if flags & required != required
                || owner.sh_type(endian) == spec::SHT_NOBITS
                || !includes(
                    section_va,
                    owner.sh_size(endian).into(),
                    va,
                    size.max(instruction_alignment(image)),
                )
                || mapped_file.is_none()
                || mapped_file != expected_file
            {
                inventory
                    .warn("Skipped an ELF function symbol outside file-backed executable code.");
                continue;
            }
            let evidence = Evidence {
                source,
                file_offset: record_offset(image, offset, i, entry_size)?,
            };
            let name = inventory.name(strings, sym.st_name(endian));
            inventory.symbol(
                Symbol {
                    va,
                    size: (size != 0).then_some(size),
                    name,
                    section: section_index.0,
                    executable: true,
                    evidence,
                },
                true,
            );
        }
    }
    Ok(())
}
