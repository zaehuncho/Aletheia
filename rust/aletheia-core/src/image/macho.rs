use super::{
    Architecture, ByteOrder, Error, FileSpan, Format, Image, Kind, MAX_LOAD_COMMANDS, MAX_SEGMENTS,
    Segment,
};
use crate::cancellation::Cancellation;
use object::endian::Endianness;
use object::macho as spec;
use object::read::macho::{FatArch, MachHeader, MachOFatFile, Segment as MachSegment};
use std::mem::{size_of, size_of_val};

const MAX_SLICES: usize = 32;

pub(super) fn parse(
    bytes: &[u8],
    file: FileSpan,
    cancel: Cancellation<'_>,
) -> Result<Image, Error> {
    match bytes.get(..4) {
        Some([0xfe, 0xed, 0xfa, 0xce] | [0xce, 0xfa, 0xed, 0xfe]) => {
            parse_class::<spec::MachHeader32<Endianness>>(bytes, file, cancel)
        }
        Some([0xfe, 0xed, 0xfa, 0xcf] | [0xcf, 0xfa, 0xed, 0xfe]) => {
            parse_class::<spec::MachHeader64<Endianness>>(bytes, file, cancel)
        }
        _ => Err(Error::Invalid("Mach-O slice is missing a thin header")),
    }
}

fn parse_class<H: MachHeader<Endian = Endianness>>(
    bytes: &[u8],
    file: FileSpan,
    cancel: Cancellation<'_>,
) -> Result<Image, Error> {
    let header = H::parse(bytes, 0)?;
    let endian = header.endian()?;
    let kind = match header.filetype(endian) {
        spec::MH_EXECUTE => Kind::Executable,
        spec::MH_DYLIB => Kind::SharedObject,
        spec::MH_BUNDLE => Kind::Bundle,
        _ => {
            return Err(Error::Unsupported(
                "Mach-O requires MH_EXECUTE, MH_DYLIB, or MH_BUNDLE",
            ));
        }
    };
    let machine = header.cputype(endian);
    let architecture = match machine {
        spec::CPU_TYPE_X86 => Architecture::X86,
        spec::CPU_TYPE_X86_64 => Architecture::X86_64,
        spec::CPU_TYPE_ARM => Architecture::Arm,
        spec::CPU_TYPE_ARM64 | spec::CPU_TYPE_ARM64_32 => Architecture::Arm64,
        spec::CPU_TYPE_POWERPC | spec::CPU_TYPE_POWERPC64 => Architecture::PowerPc,
        _ => Architecture::Other,
    };
    if header.ncmds(endian) as usize > MAX_LOAD_COMMANDS {
        return Err(Error::Limit("too many Mach-O load commands"));
    }
    let mut segments = Vec::new();
    let mut command_bytes = 0;
    let mut entry_offset = None;
    let mut commands = header.load_commands(endian, bytes, 0)?;
    let mut index = 0;
    let alignment = if header.is_type_64() { 8 } else { 4 };
    while let Some(command) = commands.next()? {
        cancel.check()?;
        if command.cmdsize() % alignment != 0 {
            return Err(Error::Invalid("misaligned Mach-O load command size"));
        }
        command_bytes += command.cmdsize();
        if let Some((segment, section_bytes)) = H::Segment::from_command(command)? {
            if segments.len() == MAX_SEGMENTS {
                return Err(Error::Limit("too many loadable segments"));
            }
            if (segment.nsects(endian) as usize).checked_mul(size_of::<H::Section>())
                != Some(section_bytes.len())
            {
                return Err(Error::Invalid("invalid Mach-O segment section table size"));
            }
            let virtual_address: u64 = segment.vmaddr(endian).into();
            let memory_size: u64 = segment.vmsize(endian).into();
            let (offset, length) = segment.file_range(endian);
            let backed_address = if segment.flags(endian) & spec::SG_HIGHVM != 0 {
                virtual_address
                    .checked_add(memory_size)
                    .and_then(|end| end.checked_sub(length))
                    .ok_or(Error::Invalid("invalid high-VM range"))?
            } else {
                virtual_address
            };
            let protections = segment.initprot(endian);
            segments.push(Segment {
                name: Some(String::from_utf8_lossy(segment.name()).into_owned()),
                index,
                virtual_address,
                memory_size,
                backed_address,
                file: FileSpan {
                    offset: file
                        .offset
                        .checked_add(offset)
                        .ok_or(Error::Invalid("Mach-O file offset overflows"))?,
                    length,
                },
                readable: protections & spec::VM_PROT_READ != 0,
                writable: protections & spec::VM_PROT_WRITE != 0,
                executable: protections & spec::VM_PROT_EXECUTE != 0,
            });
        } else if matches!(command.cmd(), spec::LC_SEGMENT | spec::LC_SEGMENT_64) {
            return Err(Error::Invalid(
                "Mach-O segment width disagrees with the header",
            ));
        } else if let Some(entry) = command.entry_point()? {
            let previous = entry_offset.replace(entry.entryoff.get(endian));
            if kind != Kind::Executable
                || command.cmdsize() as usize != size_of::<spec::EntryPointCommand<Endianness>>()
                || previous.is_some()
            {
                return Err(Error::Invalid("unexpected or duplicate Mach-O LC_MAIN"));
            }
        }
        index += 1;
    }
    if command_bytes != header.sizeofcmds(endian) {
        return Err(Error::Invalid(
            "Mach-O load commands do not fill the declared table",
        ));
    }
    let entry = entry_offset
        .map(|offset| {
            // dyld adds LC_MAIN.entryoff to the preferred __TEXT address.
            let mut text = segments
                .iter()
                .filter(|segment| segment.name.as_deref() == Some("__TEXT"));
            let segment = text
                .next()
                .ok_or(Error::Invalid("Mach-O entry has no __TEXT segment"))?;
            if text.next().is_some() {
                return Err(Error::Invalid("Mach-O entry has multiple __TEXT segments"));
            }
            segment
                .virtual_address
                .checked_add(offset)
                .ok_or(Error::Invalid("Mach-O entry address overflows"))
        })
        .transpose()?;
    Image {
        format: Format::MachO,
        kind,
        architecture,
        machine,
        machine_subtype: Some(header.cpusubtype(endian)),
        address_bits: if header.is_type_64() { 64 } else { 32 },
        byte_order: ByteOrder::from_big(header.is_big_endian()),
        file,
        entry,
        segments,
    }
    .validate()
}

pub(super) fn parse_universal(bytes: &[u8], cancel: Cancellation<'_>) -> Result<Vec<Image>, Error> {
    if bytes.get(3) == Some(&0xbf) {
        parse_fat::<spec::FatArch64>(bytes, cancel)
    } else {
        parse_fat::<spec::FatArch32>(bytes, cancel)
    }
}

fn parse_fat<F: FatArch>(bytes: &[u8], cancel: Cancellation<'_>) -> Result<Vec<Image>, Error> {
    let table = MachOFatFile::<F>::parse(bytes)?;
    let count = table.arches().len();
    if count == 0 || count > MAX_SLICES {
        return Err(Error::Limit("invalid universal Mach-O slice count"));
    }
    let table_end = (size_of::<spec::FatHeader>() + size_of_val(table.arches())) as u64;
    let mut images: Vec<Image> = Vec::with_capacity(count);
    for arch in table.arches() {
        cancel.check()?;
        let (offset, length) = arch.file_range();
        let span = FileSpan { offset, length };
        let end = span
            .end()
            .ok_or(Error::Invalid("universal Mach-O slice range overflows"))?;
        let alignment = 1_u64.checked_shl(arch.align());
        if offset < table_end || length == 0 || alignment.is_none_or(|align| offset % align != 0) {
            return Err(Error::Invalid(
                "invalid universal Mach-O slice offset, size, or alignment",
            ));
        }
        if images.iter().any(|image| {
            image.file.offset < end && image.file.end().is_some_and(|right| offset < right)
        }) {
            return Err(Error::Invalid("overlapping universal Mach-O slices"));
        }
        let slice = span
            .bytes(bytes)
            .ok_or(Error::Invalid("universal Mach-O slice is outside the file"))?;
        let image = parse(slice, span, cancel)?;
        if image.machine != arch.cputype() || image.machine_subtype != Some(arch.cpusubtype()) {
            return Err(Error::Invalid(
                "universal Mach-O slice CPU disagrees with the table",
            ));
        }
        if images.iter().any(|other| {
            image.machine == other.machine && image.machine_subtype == other.machine_subtype
        }) {
            return Err(Error::Invalid("duplicate universal Mach-O CPU and subtype"));
        }
        images.push(image);
    }
    Ok(images)
}
