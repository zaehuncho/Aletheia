use super::*;
use object::elf as spec;
use object::endian::Endianness;
use object::read::elf::{FileHeader, ProgramHeader};
use std::mem::size_of;

pub(super) fn parse(
    bytes: &[u8],
    file: FileSpan,
    cancel: Cancellation<'_>,
) -> Result<Image, Error> {
    match bytes.get(4).copied() {
        Some(spec::ELFCLASS32) => {
            parse_class::<spec::FileHeader32<Endianness>>(bytes, file, cancel)
        }
        Some(spec::ELFCLASS64) => {
            parse_class::<spec::FileHeader64<Endianness>>(bytes, file, cancel)
        }
        _ => Err(Error::Invalid("unknown or missing ELF class")),
    }
}

fn parse_class<H: FileHeader<Endian = Endianness>>(
    bytes: &[u8],
    file: FileSpan,
    cancel: Cancellation<'_>,
) -> Result<Image, Error> {
    let header = H::parse(bytes)?;
    let endian = header.endian()?;
    let header_size = size_of::<H>();
    if usize::from(header.e_ehsize(endian)) != header_size
        || header.e_version(endian) != u32::from(spec::EV_CURRENT)
    {
        return Err(Error::Invalid("invalid ELF header size or version"));
    }
    let kind = match header.e_type(endian) {
        spec::ET_EXEC => Kind::Executable,
        spec::ET_DYN => Kind::SharedObject,
        _ => return Err(Error::Unsupported("ELF requires ET_EXEC or ET_DYN")),
    };
    let machine = header.e_machine(endian);
    let architecture = match machine {
        spec::EM_386 => Architecture::X86,
        spec::EM_X86_64 => Architecture::X86_64,
        spec::EM_ARM => Architecture::Arm,
        spec::EM_AARCH64 => Architecture::Arm64,
        spec::EM_RISCV => Architecture::RiscV,
        spec::EM_PPC | spec::EM_PPC64 => Architecture::PowerPc,
        _ => Architecture::Other,
    };
    if header.e_phoff(endian).into() < header_size as u64 {
        return Err(Error::Invalid(
            "ELF program table overlaps or omits the file header",
        ));
    }
    if header.phnum(endian, bytes)? > MAX_LOAD_COMMANDS {
        return Err(Error::Limit("too many ELF program headers"));
    }
    let mut segments = Vec::new();
    for (index, segment) in header.program_headers(endian, bytes)?.iter().enumerate() {
        cancel.check()?;
        if segment.p_type(endian) != spec::PT_LOAD {
            continue;
        }
        if segments.len() == MAX_SEGMENTS {
            return Err(Error::Limit("too many loadable segments"));
        }
        let address: u64 = segment.p_vaddr(endian).into();
        let offset: u64 = segment.p_offset(endian).into();
        let align: u64 = segment.p_align(endian).into();
        if align > 1 && (!align.is_power_of_two() || address % align != offset % align) {
            return Err(Error::Invalid(
                "ELF load segment has inconsistent alignment",
            ));
        }
        let flags = segment.p_flags(endian);
        segments.push(Segment {
            name: None,
            index,
            virtual_address: address,
            memory_size: segment.p_memsz(endian).into(),
            backed_address: address,
            file: FileSpan {
                offset,
                length: segment.p_filesz(endian).into(),
            },
            readable: flags & spec::PF_R != 0,
            writable: flags & spec::PF_W != 0,
            executable: flags & spec::PF_X != 0,
        });
    }
    let entry = header.e_entry(endian).into();
    Image {
        format: Format::Elf,
        kind,
        architecture,
        machine: u32::from(machine),
        machine_subtype: None,
        address_bits: if header.is_type_64() { 64 } else { 32 },
        byte_order: ByteOrder::from_big(header.is_big_endian()),
        file,
        entry: (entry != 0).then_some(entry),
        segments,
    }
    .validate()
}
