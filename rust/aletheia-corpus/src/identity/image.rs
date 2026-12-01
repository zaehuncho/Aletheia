//! A bounded reader for the PE32+ facts the data truth needs (corpus
//! truth-objects package): the image base, `SizeOfImage`, `SizeOfHeaders`,
//! every section header with its characteristics, and the base relocation
//! table with the image address each relocated slot holds.
//!
//! The format is the PE/COFF specification (Microsoft, "PE Format": the
//! optional header, the section table, and "The .reloc Section"). This is
//! not aletheia-core's PE parser, nor the build driver's
//! ([`crate::build::pe`]), whose section records carry no characteristics;
//! it reads only the headers and the relocation directory.
//!
//! Hostile input is bounded: at most [`MAX_SECTIONS`] sections and
//! [`MAX_RELOCATIONS`] relocations; every offset, size, and sum is checked
//! before use; a relocation block must be at least 8 bytes and lie inside
//! the directory, so the block loop always advances. Only the x64 entry
//! kinds `IMAGE_REL_BASED_DIR64` and the `IMAGE_REL_BASED_ABSOLUTE`
//! padding are accepted; any other kind is an [`ImageError::Unsupported`].

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Largest image read, in bytes (the build driver's limit).
pub const MAX_IMAGE_BYTES: usize = crate::build::pe::MAX_IMAGE_BYTES;
/// Most section headers read.
pub const MAX_SECTIONS: usize = 96;
/// Most base relocations read.
pub const MAX_RELOCATIONS: usize = 1_000_000;

/// `IMAGE_SCN_CNT_CODE`.
pub const SCN_CNT_CODE: u32 = 0x0000_0020;
/// `IMAGE_SCN_CNT_INITIALIZED_DATA`.
pub const SCN_CNT_INITIALIZED_DATA: u32 = 0x0000_0040;
/// `IMAGE_SCN_CNT_UNINITIALIZED_DATA`.
pub const SCN_CNT_UNINITIALIZED_DATA: u32 = 0x0000_0080;
/// `IMAGE_SCN_MEM_EXECUTE`.
pub const SCN_MEM_EXECUTE: u32 = 0x2000_0000;
/// `IMAGE_SCN_MEM_WRITE`.
pub const SCN_MEM_WRITE: u32 = 0x8000_0000;

const PE32_PLUS_MAGIC: u16 = 0x20b;
const DIRECTORY_BASE_RELOCATION: usize = 5;
const REL_BASED_ABSOLUTE: u16 = 0;
const REL_BASED_DIR64: u16 = 10;
/// Bytes a `DIR64` slot holds.
pub const SLOT_BYTES: u64 = 8;

/// Why the image headers or relocations were refused.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum ImageError {
    #[error("image larger than {MAX_IMAGE_BYTES} bytes")]
    TooLarge,
    #[error("truncated {0}")]
    Truncated(&'static str),
    #[error("bad {0} signature")]
    BadSignature(&'static str),
    #[error("not a PE32+ image")]
    NotPe32Plus,
    #[error("more than the limit of {0}")]
    TooMany(&'static str),
    #[error("{0} points outside the image")]
    BadRva(&'static str),
    #[error("unsupported {0}")]
    Unsupported(&'static str),
    #[error("relocation at {0:#x} is listed twice")]
    DuplicateRelocation(u64),
    #[error("relocation at {rva:#x}: {reason}")]
    BadSlot { rva: u64, reason: &'static str },
}

impl ImageError {
    /// A stable code naming the variant.
    pub fn code(&self) -> &'static str {
        match self {
            Self::TooLarge => "too_large",
            Self::Truncated(_) => "truncated",
            Self::BadSignature(_) => "bad_signature",
            Self::NotPe32Plus => "not_pe32_plus",
            Self::TooMany(_) => "too_many",
            Self::BadRva(_) => "bad_rva",
            Self::Unsupported(_) => "unsupported",
            Self::DuplicateRelocation(_) => "duplicate_relocation",
            Self::BadSlot { .. } => "bad_slot",
        }
    }
}

/// One section header with its characteristics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SectionInfo {
    /// 1-based index, as the PDB and the MAP number sections.
    pub index: u16,
    pub name: String,
    pub virtual_address: u32,
    /// `VirtualSize`, or `SizeOfRawData` when it is 0.
    pub virtual_size: u32,
    pub raw_offset: u32,
    pub raw_size: u32,
    pub characteristics: u32,
}

impl SectionInfo {
    /// Holds code or is executable.
    pub fn is_executable(&self) -> bool {
        self.characteristics & (SCN_MEM_EXECUTE | SCN_CNT_CODE) != 0
    }

    /// Holds initialized or uninitialized data and is not executable.
    pub fn is_data(&self) -> bool {
        !self.is_executable()
            && self.characteristics & (SCN_CNT_INITIALIZED_DATA | SCN_CNT_UNINITIALIZED_DATA) != 0
    }

    /// A data section mapped writable.
    pub fn is_writable_data(&self) -> bool {
        self.is_data() && self.characteristics & SCN_MEM_WRITE != 0
    }

    /// Whether `[rva, rva + size)` lies inside the section's virtual range.
    pub fn contains(&self, rva: u64, size: u64) -> bool {
        let start = u64::from(self.virtual_address);
        let end = start + u64::from(self.virtual_size);
        rva >= start && rva.checked_add(size).is_some_and(|last| last <= end)
    }

    /// The file offset of `[rva, rva + size)` when it lies inside the
    /// section's initialized (raw) bytes.
    fn file_offset(&self, rva: u64, size: u64) -> Option<usize> {
        let start = u64::from(self.virtual_address);
        let initialized = u64::from(self.raw_size.min(self.virtual_size));
        let delta = rva.checked_sub(start)?;
        if delta.checked_add(size)? > initialized {
            return None;
        }
        usize::try_from(u64::from(self.raw_offset) + delta).ok()
    }
}

/// One `DIR64` base relocation: the slot and the image address it holds,
/// as an RVA.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Relocation {
    pub rva: u64,
    pub target_rva: u64,
}

/// The parsed headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageLayout {
    pub image_base: u64,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    pub sections: Vec<SectionInfo>,
    relocation_directory: Option<(u32, u32)>,
}

impl ImageLayout {
    /// Parses the DOS, PE, COFF, and PE32+ optional headers and the section
    /// table.
    pub fn parse(bytes: &[u8]) -> Result<Self, ImageError> {
        if bytes.len() > MAX_IMAGE_BYTES {
            return Err(ImageError::TooLarge);
        }
        if u16_at(bytes, 0).ok_or(ImageError::Truncated("DOS header"))? != 0x5a4d {
            return Err(ImageError::BadSignature("DOS"));
        }
        let pe = u32_at(bytes, 0x3c).ok_or(ImageError::Truncated("DOS header"))? as usize;
        if u32_at(bytes, pe).ok_or(ImageError::Truncated("PE signature"))? != 0x0000_4550 {
            return Err(ImageError::BadSignature("PE"));
        }
        let coff = pe + 4;
        let header =
            |offset: usize, what| u16_at(bytes, coff + offset).ok_or(ImageError::Truncated(what));
        let section_count = usize::from(header(2, "COFF header")?);
        let optional_size = usize::from(header(16, "COFF header")?);
        let optional = coff + 20;
        if u16_at(bytes, optional).ok_or(ImageError::Truncated("optional header"))?
            != PE32_PLUS_MAGIC
        {
            return Err(ImageError::NotPe32Plus);
        }
        let image_base =
            u64_at(bytes, optional + 24).ok_or(ImageError::Truncated("optional header"))?;
        let size_of_image =
            u32_at(bytes, optional + 56).ok_or(ImageError::Truncated("optional header"))?;
        let size_of_headers =
            u32_at(bytes, optional + 60).ok_or(ImageError::Truncated("optional header"))?;
        let directory_count =
            u32_at(bytes, optional + 108).ok_or(ImageError::Truncated("optional header"))? as usize;
        let relocation_directory = if directory_count > DIRECTORY_BASE_RELOCATION {
            let at = optional + 112 + DIRECTORY_BASE_RELOCATION * 8;
            if at + 8 > optional + optional_size {
                return Err(ImageError::Truncated("data directories"));
            }
            let rva = u32_at(bytes, at).ok_or(ImageError::Truncated("data directories"))?;
            let size = u32_at(bytes, at + 4).ok_or(ImageError::Truncated("data directories"))?;
            (rva != 0 && size != 0).then_some((rva, size))
        } else {
            None
        };
        if section_count > MAX_SECTIONS {
            return Err(ImageError::TooMany("sections"));
        }
        let table = optional + optional_size;
        let mut sections = Vec::with_capacity(section_count);
        for index in 0..section_count {
            let at = table + index * 40;
            let raw_name = bytes
                .get(at..at + 8)
                .ok_or(ImageError::Truncated("section table"))?;
            let length = raw_name.iter().position(|&b| b == 0).unwrap_or(8);
            let name = &raw_name[..length];
            if !name.iter().all(u8::is_ascii_graphic) {
                return Err(ImageError::Unsupported("section name"));
            }
            let field =
                |offset| u32_at(bytes, at + offset).ok_or(ImageError::Truncated("section table"));
            let raw_size = field(16)?;
            let virtual_size = match field(8)? {
                0 => raw_size,
                size => size,
            };
            let virtual_address = field(12)?;
            if u64::from(virtual_address) + u64::from(virtual_size) > u64::from(size_of_image) {
                return Err(ImageError::BadRva("section"));
            }
            sections.push(SectionInfo {
                index: u16::try_from(index + 1).map_err(|_| ImageError::TooMany("sections"))?,
                name: String::from_utf8_lossy(name).into_owned(),
                virtual_address,
                virtual_size,
                raw_offset: field(20)?,
                raw_size,
                characteristics: field(36)?,
            });
        }
        Ok(Self {
            image_base,
            size_of_image,
            size_of_headers,
            sections,
            relocation_directory,
        })
    }

    /// The section with 1-based index `index`.
    pub fn section(&self, index: u16) -> Option<&SectionInfo> {
        self.sections.get(usize::from(index).checked_sub(1)?)
    }

    /// The section whose virtual range holds `rva`.
    pub fn section_at(&self, rva: u64) -> Option<&SectionInfo> {
        self.sections
            .iter()
            .find(|section| section.contains(rva, 1))
    }

    /// RVA of `section:offset` (1-based section index).
    pub fn rva(&self, section: u16, offset: u32) -> Option<u64> {
        self.section(section)
            .map(|header| u64::from(header.virtual_address) + u64::from(offset))
    }

    /// Every `DIR64` base relocation, sorted by slot RVA, with the image
    /// address its slot holds in the file (the preferred-base value) minus
    /// the image base. Each slot must lie in one section's initialized
    /// bytes, and each target inside the image (`SizeOfImage`). Empty when
    /// the image has no relocation directory.
    pub fn relocations(&self, bytes: &[u8]) -> Result<Vec<Relocation>, ImageError> {
        let Some((directory, size)) = self.relocation_directory else {
            return Ok(Vec::new());
        };
        let holder = self
            .section_at(u64::from(directory))
            .ok_or(ImageError::BadRva("relocation directory"))?;
        let start = holder
            .file_offset(u64::from(directory), u64::from(size))
            .ok_or(ImageError::BadRva("relocation directory"))?;
        let table = bytes
            .get(start..start.saturating_add(size as usize))
            .ok_or(ImageError::BadRva("relocation directory"))?;
        let mut slots: BTreeSet<u64> = BTreeSet::new();
        let mut at = 0usize;
        while at < table.len() {
            let page = u32_at(table, at).ok_or(ImageError::Truncated("relocation block"))?;
            let block =
                u32_at(table, at + 4).ok_or(ImageError::Truncated("relocation block"))? as usize;
            if block < 8 || !block.is_multiple_of(2) || at + block > table.len() {
                return Err(ImageError::Truncated("relocation block"));
            }
            for entry in (at + 8..at + block).step_by(2) {
                let value = u16_at(table, entry).ok_or(ImageError::Truncated("relocation"))?;
                match value >> 12 {
                    REL_BASED_ABSOLUTE => {}
                    REL_BASED_DIR64 => {
                        let rva = u64::from(page) + u64::from(value & 0x0fff);
                        if !slots.insert(rva) {
                            return Err(ImageError::DuplicateRelocation(rva));
                        }
                        if slots.len() > MAX_RELOCATIONS {
                            return Err(ImageError::TooMany("relocations"));
                        }
                    }
                    _ => return Err(ImageError::Unsupported("relocation kind")),
                }
            }
            at += block;
        }
        let mut relocations = Vec::with_capacity(slots.len());
        for rva in slots {
            let bad = |reason| ImageError::BadSlot { rva, reason };
            let section = self
                .section_at(rva)
                .ok_or(bad("the slot is in no section"))?;
            let offset = section
                .file_offset(rva, SLOT_BYTES)
                .ok_or(bad("the slot is not in its section's initialized bytes"))?;
            let value = u64_at(bytes, offset).ok_or(bad("the slot is past the file"))?;
            let target_rva = value
                .checked_sub(self.image_base)
                .filter(|&target| target < u64::from(self.size_of_image))
                .ok_or(bad("the slot's address is outside the image"))?;
            relocations.push(Relocation { rva, target_rva });
        }
        Ok(relocations)
    }
}

fn u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn u64_at(bytes: &[u8], offset: usize) -> Option<u64> {
    let slice = bytes.get(offset..offset.checked_add(8)?)?;
    let mut word = [0u8; 8];
    word.copy_from_slice(slice);
    Some(u64::from_le_bytes(word))
}
