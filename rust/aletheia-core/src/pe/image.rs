use super::{PE32, PE32_PLUS, PeInfo, rva_range, u16_le, u32_le, u64_le};

/// The file view shared by the PE directory readers.
pub(super) struct Image<'a> {
    pub(super) bytes: &'a [u8],
    pub(super) pe: &'a PeInfo,
    directories: &'a [[u8; 8]],
    section_headers: &'a [[u8; 40]],
    pub(super) pointer_size: usize,
}

impl<'a> Image<'a> {
    pub(super) fn new(bytes: &'a [u8], pe: &'a PeInfo) -> Option<Self> {
        if !pe.ok {
            return None;
        }
        let header = u32_le(bytes.get(0x3c..0x40)?, 0) as usize;
        let optional = header.checked_add(24)?;
        let size = u16_le(bytes.get(header.checked_add(20)?..optional)?, 0) as usize;
        let section_table = optional.checked_add(size)?;
        let data = bytes.get(optional..section_table)?;
        let section_end = section_table.checked_add(pe.sections.len().checked_mul(40)?)?;
        let section_headers = bytes.get(section_table..section_end)?.as_chunks::<40>().0;
        let (start, pointer_size): (usize, usize) = match u16_le(data.get(..2)?, 0) {
            PE32 => (96, 4),
            PE32_PLUS => (112, 8),
            _ => return None,
        };
        let count = u32_le(data.get(start - 4..start)?, 0) as usize;
        let directories = data
            .get(start..start.checked_add(count.checked_mul(8)?)?)?
            .as_chunks::<8>()
            .0;
        Some(Self {
            bytes,
            pe,
            directories,
            section_headers,
            pointer_size,
        })
    }

    pub(super) fn section_characteristics(&self, index: usize) -> Option<u32> {
        self.section_headers
            .get(index)
            .map(|header| u32_le(header, 36))
    }

    pub(super) fn directory(&self, index: usize) -> Option<(u32, usize)> {
        let entry = self.directories.get(index)?;
        let result = (u32_le(entry, 0), u32_le(entry, 4) as usize);
        (result != (0, 0)).then_some(result)
    }

    pub(super) fn backed_region(&self, rva: u32, minimum: usize) -> Option<&'a [u8]> {
        let (start, end) = rva_range(
            &self.pe.sections,
            self.pe.size_of_headers,
            rva,
            minimum,
            self.bytes.len(),
        )?;
        let size =
            (end - start).min(usize::try_from((1u64 << 32) - u64::from(rva)).unwrap_or(usize::MAX));
        self.bytes.get(start..start.checked_add(size)?)
    }

    pub(super) fn header(&self, rva: u32, declared: usize, size: usize) -> Option<&'a [u8]> {
        if declared < size {
            return None;
        }
        self.backed_region(rva, size)?.get(..size)
    }

    pub(super) fn pointer(&self, data: &[u8], offset: usize) -> u64 {
        if self.pointer_size == 8 {
            u64_le(data, offset)
        } else {
            u64::from(u32_le(data, offset))
        }
    }

    pub(super) fn va_to_rva(&self, address: u64) -> Option<u32> {
        u32::try_from(address.checked_sub(self.pe.image_base)?).ok()
    }

    pub(super) fn executable(&self, rva: u32) -> bool {
        rva != 0
            && self
                .pe
                .sections
                .iter()
                .find(|section| section.contains_rva(rva))
                .is_some_and(|section| section.executable && rva - section.vaddr < section.raw_size)
    }
}
