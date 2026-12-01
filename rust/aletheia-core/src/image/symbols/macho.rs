use super::*;
use crate::image::{ByteOrder, MAX_LOAD_COMMANDS};
use object::endian::Endianness;
use object::macho as spec;
use object::read::Bytes;
use object::read::macho::{MachHeader, Nlist, Section, Segment as MachSegment};
use std::mem::size_of;

pub(super) fn read<'a>(
    bytes: &'a [u8],
    image: &Image,
    inventory: &mut Inventory<'a>,
    cancel: Cancellation<'_>,
) -> Result<(), Error> {
    match image.address_bits() {
        32 => read_class::<spec::MachHeader32<Endianness>>(bytes, image, inventory, cancel),
        64 => read_class::<spec::MachHeader64<Endianness>>(bytes, image, inventory, cancel),
        _ => Err(Error::Unsupported(
            "Mach-O symbol reader requires a 32- or 64-bit image",
        )),
    }
}

struct SectionInfo {
    va: u64,
    size: u64,
    segment: usize,
    file: Option<u64>,
    instructions: bool,
}

fn read_class<'a, H: MachHeader<Endian = Endianness>>(
    bytes: &'a [u8],
    image: &Image,
    inventory: &mut Inventory<'a>,
    cancel: Cancellation<'_>,
) -> Result<(), Error> {
    let header = H::parse(bytes, 0)?;
    let endian = header.endian()?;
    if header.cputype(endian) != image.machine()
        || Some(header.cpusubtype(endian)) != image.machine_subtype()
        || ByteOrder::from_big(header.is_big_endian()) != image.byte_order()
    {
        return Err(Error::Invalid(
            "Mach-O header disagrees with the selected image",
        ));
    }
    if header.ncmds(endian) as usize > MAX_LOAD_COMMANDS {
        return Err(Error::Limit("too many Mach-O load commands"));
    }
    let mut sections = Vec::new();
    let mut symtab = None;
    let mut starts = None;
    let mut commands = header.load_commands(endian, bytes, 0)?;
    let mut index = 0;
    while let Some(command) = commands.next()? {
        cancel.check()?;
        match command.cmd() {
            spec::LC_SYMTAB => {
                if symtab.is_some()
                    || command.cmdsize() as usize != size_of::<spec::SymtabCommand<Endianness>>()
                {
                    return Err(Error::Invalid("invalid or duplicate Mach-O LC_SYMTAB"));
                }
                symtab = Some(command.data()?);
            }
            spec::LC_FUNCTION_STARTS => {
                if starts.is_some()
                    || command.cmdsize() as usize
                        != size_of::<spec::LinkeditDataCommand<Endianness>>()
                {
                    return Err(Error::Invalid(
                        "invalid or duplicate Mach-O LC_FUNCTION_STARTS",
                    ));
                }
                starts = Some(command.data::<spec::LinkeditDataCommand<Endianness>>()?);
            }
            spec::LC_SEGMENT | spec::LC_SEGMENT_64 => {
                let (segment, bytes) = H::Segment::from_command(command)?.ok_or(Error::Invalid(
                    "Mach-O segment width disagrees with the header",
                ))?;
                let entries = object::pod::slice_from_all_bytes::<H::Section>(bytes)
                    .map_err(|_| Error::Invalid("invalid Mach-O section table"))?;
                if entries.len() != segment.nsects(endian) as usize {
                    return Err(Error::Invalid("invalid Mach-O section count"));
                }
                // n_sect is an unsigned byte and cannot refer beyond this prefix.
                let remaining = usize::from(u8::MAX) - sections.len();
                for section in entries.iter().take(remaining) {
                    let flags = section.flags(endian);
                    sections.push(SectionInfo {
                        va: section.addr(endian).into(),
                        size: section.size(endian).into(),
                        segment: index,
                        file: section.file_range(endian).map(|(offset, _)| offset),
                        instructions: flags
                            & (spec::S_ATTR_PURE_INSTRUCTIONS | spec::S_ATTR_SOME_INSTRUCTIONS)
                            != 0
                            && section.section_type(endian) != spec::S_SYMBOL_STUBS,
                    });
                }
            }
            _ => {}
        }
        index += 1;
    }
    if let Some(command) = starts {
        read_starts(
            bytes,
            image,
            command.dataoff.get(endian),
            command.datasize.get(endian),
            inventory,
            cancel,
        )?;
    }
    if let Some(command) = symtab {
        read_symbols::<H>(bytes, image, &sections, command, endian, inventory, cancel)?;
    }
    Ok(())
}

fn read_symbols<'a, H: MachHeader<Endian = Endianness>>(
    bytes: &'a [u8],
    image: &Image,
    sections: &[SectionInfo],
    command: &spec::SymtabCommand<Endianness>,
    endian: Endianness,
    inventory: &mut Inventory<'a>,
    cancel: Cancellation<'_>,
) -> Result<(), Error> {
    let Ok(table) = command.symbols::<H, _>(endian, bytes) else {
        inventory.warn("Skipped a Mach-O symbol table outside the selected file slice.");
        return Ok(());
    };
    let strings = byte_range(
        bytes,
        command.stroff.get(endian),
        command.strsize.get(endian),
    )
    .unwrap_or_default();
    for (i, sym) in table.iter().enumerate() {
        cancel.check()?;
        if !inventory.take_symbol() {
            break;
        }
        if !sym.is_definition() {
            continue;
        }
        let index = usize::from(sym.n_sect());
        let va = sym.n_value(endian).into();
        let section = index.checked_sub(1).and_then(|index| sections.get(index));
        let owner = section
            .zip(segment_at(image, va))
            .filter(|(section, segment)| {
                section.segment == segment.index
                    && includes(section.va, section.size, va, 1)
                    && includes(
                        segment.virtual_address,
                        segment.memory_size,
                        section.va,
                        section.size,
                    )
            });
        let Some((section, _)) = owner else {
            inventory.warn("Skipped a Mach-O symbol outside its mapped section.");
            continue;
        };
        let expected = section.file.and_then(|offset| {
            offset
                .checked_add(va - section.va)?
                .checked_add(image.file_span().offset)
        });
        let mapped = executable_offset(image, va, 0);
        let executable = section.instructions
            && includes(section.va, section.size, va, instruction_alignment(image))
            && mapped.is_some()
            && mapped == expected;
        let evidence = Evidence {
            source: Source::MachSymtab,
            file_offset: record_offset(
                image,
                command.symoff.get(endian).into(),
                i,
                size_of::<H::Nlist>(),
            )?,
        };
        let name = inventory.name(strings, sym.n_strx(endian));
        inventory.symbol(
            Symbol {
                va,
                size: None,
                name,
                section: index,
                executable,
                evidence,
            },
            executable && sym.n_desc(endian) & spec::N_ALT_ENTRY == 0,
        );
    }
    Ok(())
}

fn read_starts(
    bytes: &[u8],
    image: &Image,
    offset: u32,
    size: u32,
    inventory: &mut Inventory<'_>,
    cancel: Cancellation<'_>,
) -> Result<(), Error> {
    let Some(data) = byte_range(bytes, offset, size) else {
        inventory.warn("Skipped Mach-O function starts outside the selected file slice.");
        return Ok(());
    };
    if data.is_empty() {
        return Ok(());
    }
    let mut text = image
        .segments()
        .iter()
        .filter(|segment| segment.name.as_deref() == Some("__TEXT"));
    let Some(base) = text.next().filter(|_| text.next().is_none()) else {
        inventory.warn("Mach-O function starts require an unambiguous __TEXT base.");
        return Ok(());
    };
    let mut reader = Bytes(data);
    let mut va = base.virtual_address;
    let mut count = 0;
    while !reader.is_empty() {
        cancel.check()?;
        let at = data.len() - reader.len();
        let Ok(delta) = reader.read_uleb128() else {
            inventory.warn("Mach-O function starts contain a truncated or overflowing delta.");
            return Ok(());
        };
        if delta == 0 {
            return Ok(());
        }
        if count == inventory.max_starts {
            inventory.table.truncated_function_starts = true;
            return Ok(());
        }
        count += 1;
        let Some(next) = va.checked_add(delta) else {
            inventory.warn("Mach-O function start address overflows.");
            return Ok(());
        };
        va = next;
        if executable_offset(image, va, 0).is_some() {
            let evidence = Evidence {
                source: Source::MachFunctionStarts,
                file_offset: record_offset(image, offset.into(), at, 1)?,
            };
            inventory.start(va, evidence);
        } else {
            inventory.warn("Skipped a Mach-O function start outside file-backed executable code.");
        }
    }
    inventory.warn("Mach-O function starts are missing a zero terminator.");
    Ok(())
}

fn byte_range(bytes: &[u8], offset: u32, size: u32) -> Option<&[u8]> {
    let start = offset as usize;
    bytes.get(start..start.checked_add(size as usize)?)
}
