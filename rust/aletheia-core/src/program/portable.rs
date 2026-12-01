use super::*;
use crate::image::Architecture;

pub(super) fn load<'a>(
    snapshot: &'a AnalysisSnapshot,
    image_index: usize,
    cancel: Cancellation<'_>,
) -> Result<Program<'a>, LoadError> {
    cancel.check()?;
    let image = snapshot
        .portable_images()?
        .and_then(|images| images.images().get(image_index))
        .ok_or(LoadError::Slice(image_index))?;
    let arch = match (image.architecture(), image.address_bits()) {
        (Architecture::X86, 32) => ArchId::X86_32,
        (Architecture::X86_64, 64) => ArchId::X86_64,
        (Architecture::Arm64, 64) if image.machine() != object::macho::CPU_TYPE_ARM64_32 => {
            ArchId::Aarch64
        }
        _ => return Err(LoadError::Architecture),
    };
    let (format, image_base) = match image.format() {
        image::Format::Elf => {
            let first = image
                .segments()
                .first()
                .ok_or(LoadError::Mapping("ELF has no load segments"))?;
            (Format::Elf, first.virtual_address)
        }
        image::Format::MachO => (Format::MachO, text_base(image)?),
        _ => return Err(LoadError::Slice(image_index)),
    };
    let file = snapshot
        .file_bytes(0..snapshot.byte_len())
        .ok_or(LoadError::Mapping("input bytes are unavailable"))?;
    let mut ranges = Vec::new();
    for segment in image.segments() {
        cancel.check()?;
        let file_backing = if segment.file.length == 0 {
            None
        } else {
            let bytes = segment
                .file
                .bytes(file)
                .ok_or(LoadError::Mapping("portable segment exceeds the input"))?;
            Some((segment.backed_address, segment.file.offset, bytes))
        };
        let origin = match format {
            Format::Elf => Origin::ElfLoad(segment.index),
            _ => Origin::MachOSegment(segment.index),
        };
        let perms = Permissions {
            read: segment.readable,
            write: segment.writable,
            execute: segment.executable,
        };
        let missing = if segment.name.as_deref() == Some("__PAGEZERO") {
            Backing::Unavailable
        } else {
            Backing::ZeroFilled
        };
        Segment {
            va: segment.virtual_address,
            size: segment.memory_size,
            perms,
            origin,
        }
        .append(&mut ranges, file_backing, missing)?;
    }
    let mut program = Program::new(
        snapshot.sha256(cancel)?.to_owned(),
        format,
        arch,
        image.byte_order(),
        image_base,
        ranges,
    )?;
    if let Some(va) = image.entry() {
        if !program.valid_entry(va) {
            return Err(LoadError::Entry(va));
        }
        program.entry = Some(va);
        program.seeds.push(FunctionSeed {
            va,
            sources: vec![SeedSource::Entry],
        });
    }
    Ok(program)
}

fn text_base(image: &image::Image) -> Result<u64, LoadError> {
    let mut text = image
        .segments()
        .iter()
        .filter(|segment| segment.name.as_deref() == Some("__TEXT"));
    let base = text
        .next()
        .ok_or(LoadError::Mapping("Mach-O has no __TEXT segment"))?;
    if text.next().is_some() {
        return Err(LoadError::Mapping("Mach-O has multiple __TEXT segments"));
    }
    Ok(base.virtual_address)
}
