//! A bounded reader for the parts of a built PE32+ image the corpus build
//! driver checks and records (corpus WP4): the COFF and optional headers,
//! section headers, data directories, the import directory, and the export
//! directory.
//!
//! This is deliberately not aletheia-core's PE parser: the corpus stays
//! independent of the engine it scores, so the driver's own checks never pass
//! through the code under test. It reads only what the driver needs.
//!
//! Every offset and count taken from the image is checked before use, every
//! list has a fixed limit ([`MAX_SECTIONS`], [`MAX_IMPORT_MODULES`],
//! [`MAX_IMPORTS_PER_MODULE`], [`MAX_EXPORTS`]), names are bounded and must be
//! printable ASCII, and malformed input returns a [`PeError`], never a panic.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Largest image the reader accepts, in bytes.
pub const MAX_IMAGE_BYTES: usize = 64 * 1024 * 1024;
/// Most section headers read.
pub const MAX_SECTIONS: usize = 96;
/// Most import descriptors read.
pub const MAX_IMPORT_MODULES: usize = 256;
/// Most lookup-table entries read per imported module.
pub const MAX_IMPORTS_PER_MODULE: usize = 4096;
/// Most named exports read.
pub const MAX_EXPORTS: usize = 65_536;
/// Longest DLL or symbol name read, in bytes.
pub const MAX_NAME_BYTES: usize = 512;

/// `IMAGE_FILE_MACHINE_AMD64`.
pub const MACHINE_AMD64: u16 = 0x8664;
/// `IMAGE_FILE_DLL`.
pub const CHARACTERISTIC_DLL: u16 = 0x2000;

const PE32_PLUS_MAGIC: u16 = 0x20b;
const DIRECTORY_EXPORT: usize = 0;
const DIRECTORY_IMPORT: usize = 1;
const DIRECTORY_TLS: usize = 9;
const MAX_DIRECTORIES: usize = 16;
const ORDINAL_FLAG: u64 = 1 << 63;

/// Why an image was refused.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum PeError {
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
    #[error("{0} is not a bounded printable ASCII name")]
    BadName(&'static str),
}

/// One section header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Section {
    pub name: String,
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub raw_offset: u32,
    pub raw_size: u32,
}

/// One imported symbol: by name, or by ordinal.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportedSymbol {
    Name(String),
    Ordinal(u16),
}

/// The symbols imported from one DLL, in lookup-table order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportedModule {
    pub dll: String,
    pub symbols: Vec<ImportedSymbol>,
}

/// One named export and the RVA it names.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ExportedSymbol {
    pub name: String,
    pub rva: u32,
}

/// A parsed image header and section table over borrowed bytes.
#[derive(Debug, Clone)]
pub struct Image<'a> {
    bytes: &'a [u8],
    machine: u16,
    characteristics: u16,
    size_of_headers: u32,
    directories: Vec<(u32, u32)>,
    sections: Vec<Section>,
}

impl<'a> Image<'a> {
    /// Parses the DOS, PE, COFF, and PE32+ optional headers and the section
    /// table.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, PeError> {
        if bytes.len() > MAX_IMAGE_BYTES {
            return Err(PeError::TooLarge);
        }
        if read_u16(bytes, 0).ok_or(PeError::Truncated("DOS header"))? != 0x5a4d {
            return Err(PeError::BadSignature("DOS"));
        }
        let pe = read_u32(bytes, 0x3c).ok_or(PeError::Truncated("DOS header"))? as usize;
        if read_u32(bytes, pe).ok_or(PeError::Truncated("PE signature"))? != 0x0000_4550 {
            return Err(PeError::BadSignature("PE"));
        }
        let coff = pe + 4;
        let machine = read_u16(bytes, coff).ok_or(PeError::Truncated("COFF header"))?;
        let section_count =
            usize::from(read_u16(bytes, coff + 2).ok_or(PeError::Truncated("COFF header"))?);
        let optional_size =
            usize::from(read_u16(bytes, coff + 16).ok_or(PeError::Truncated("COFF header"))?);
        let characteristics =
            read_u16(bytes, coff + 18).ok_or(PeError::Truncated("COFF header"))?;
        let optional = coff + 20;
        if read_u16(bytes, optional).ok_or(PeError::Truncated("optional header"))?
            != PE32_PLUS_MAGIC
        {
            return Err(PeError::NotPe32Plus);
        }
        let size_of_headers =
            read_u32(bytes, optional + 60).ok_or(PeError::Truncated("optional header"))?;
        let directory_count =
            read_u32(bytes, optional + 108).ok_or(PeError::Truncated("optional header"))? as usize;
        let directory_count = directory_count.min(MAX_DIRECTORIES);
        if 112 + directory_count * 8 > optional_size {
            return Err(PeError::Truncated("data directories"));
        }
        let mut directories = Vec::with_capacity(directory_count);
        for index in 0..directory_count {
            let at = optional + 112 + index * 8;
            let rva = read_u32(bytes, at).ok_or(PeError::Truncated("data directories"))?;
            let size = read_u32(bytes, at + 4).ok_or(PeError::Truncated("data directories"))?;
            directories.push((rva, size));
        }
        if section_count > MAX_SECTIONS {
            return Err(PeError::TooMany("sections"));
        }
        let table = optional + optional_size;
        let mut sections = Vec::with_capacity(section_count);
        for index in 0..section_count {
            let at = table + index * 40;
            let raw_name = bytes
                .get(at..at + 8)
                .ok_or(PeError::Truncated("section table"))?;
            let length = raw_name.iter().position(|&b| b == 0).unwrap_or(8);
            let name = &raw_name[..length];
            if !name.iter().all(|b| b.is_ascii_graphic()) {
                return Err(PeError::BadName("section name"));
            }
            let field =
                |offset| read_u32(bytes, at + offset).ok_or(PeError::Truncated("section table"));
            sections.push(Section {
                name: String::from_utf8_lossy(name).into_owned(),
                virtual_size: field(8)?,
                virtual_address: field(12)?,
                raw_size: field(16)?,
                raw_offset: field(20)?,
            });
        }
        Ok(Self {
            bytes,
            machine,
            characteristics,
            size_of_headers,
            directories,
            sections,
        })
    }

    /// COFF `Machine`.
    pub fn machine(&self) -> u16 {
        self.machine
    }

    /// COFF `Characteristics`.
    pub fn characteristics(&self) -> u16 {
        self.characteristics
    }

    pub fn sections(&self) -> &[Section] {
        &self.sections
    }

    /// Data directory `index` as `(rva, size)`, or `None` when the image
    /// declares fewer directories.
    pub fn directory(&self, index: usize) -> Option<(u32, u32)> {
        self.directories.get(index).copied()
    }

    /// Whether the image has a TLS directory.
    pub fn has_tls(&self) -> bool {
        self.directory(DIRECTORY_TLS)
            .is_some_and(|(rva, size)| rva != 0 || size != 0)
    }

    /// The initialized bytes of the first section named `name`: its raw data
    /// up to the smaller of its raw and virtual sizes. `Ok(None)` when no
    /// section has that name.
    pub fn section_data(&self, name: &str) -> Result<Option<&'a [u8]>, PeError> {
        let Some(section) = self.sections.iter().find(|section| section.name == name) else {
            return Ok(None);
        };
        let start = section.raw_offset as usize;
        let length = section.raw_size.min(section.virtual_size) as usize;
        let end = start
            .checked_add(length)
            .ok_or(PeError::BadRva("section data"))?;
        self.bytes
            .get(start..end)
            .map(Some)
            .ok_or(PeError::BadRva("section data"))
    }

    /// The import directory, in descriptor order. Empty when there is none.
    pub fn imports(&self) -> Result<Vec<ImportedModule>, PeError> {
        let Some((directory, _)) = self
            .directory(DIRECTORY_IMPORT)
            .filter(|&(rva, _)| rva != 0)
        else {
            return Ok(Vec::new());
        };
        let mut modules = Vec::new();
        for index in 0..=MAX_IMPORT_MODULES {
            let at = directory
                .checked_add(index as u32 * 20)
                .ok_or(PeError::BadRva("import descriptor"))?;
            let descriptor = self.slice(at, 20, "import descriptor")?;
            if descriptor.iter().all(|&byte| byte == 0) {
                return Ok(modules);
            }
            if index == MAX_IMPORT_MODULES {
                return Err(PeError::TooMany("import modules"));
            }
            let field = |offset: usize| {
                u32::from_le_bytes([
                    descriptor[offset],
                    descriptor[offset + 1],
                    descriptor[offset + 2],
                    descriptor[offset + 3],
                ])
            };
            let lookup = match field(0) {
                0 => field(16),
                rva => rva,
            };
            let dll = self.name(field(12), "import DLL name")?;
            let mut symbols = Vec::new();
            for entry in 0..=MAX_IMPORTS_PER_MODULE {
                let thunk = lookup
                    .checked_add(entry as u32 * 8)
                    .ok_or(PeError::BadRva("import lookup table"))?;
                let value = self.u64_at(thunk, "import lookup table")?;
                if value == 0 {
                    break;
                }
                if entry == MAX_IMPORTS_PER_MODULE {
                    return Err(PeError::TooMany("imports per module"));
                }
                if value & ORDINAL_FLAG != 0 {
                    symbols.push(ImportedSymbol::Ordinal(value as u16));
                } else {
                    let hint_name = u32::try_from(value & 0x7fff_ffff)
                        .map_err(|_| PeError::BadRva("import name"))?;
                    let name_rva = hint_name
                        .checked_add(2)
                        .ok_or(PeError::BadRva("import name"))?;
                    symbols.push(ImportedSymbol::Name(self.name(name_rva, "import name")?));
                }
            }
            modules.push(ImportedModule { dll, symbols });
        }
        Err(PeError::TooMany("import modules"))
    }

    /// The named exports, in name-table order. Empty when there is no export
    /// directory.
    pub fn exports(&self) -> Result<Vec<ExportedSymbol>, PeError> {
        let Some((directory, _)) = self
            .directory(DIRECTORY_EXPORT)
            .filter(|&(rva, _)| rva != 0)
        else {
            return Ok(Vec::new());
        };
        let header = self.slice(directory, 40, "export directory")?;
        let field = |offset: usize| {
            u32::from_le_bytes([
                header[offset],
                header[offset + 1],
                header[offset + 2],
                header[offset + 3],
            ])
        };
        let function_count = field(20) as usize;
        let name_count = field(24) as usize;
        if name_count > MAX_EXPORTS || function_count > MAX_EXPORTS {
            return Err(PeError::TooMany("exports"));
        }
        let (functions, names, ordinals) = (field(28), field(32), field(36));
        let mut exports = Vec::with_capacity(name_count);
        // Every index is below MAX_EXPORTS, so `index * 4` fits a u32; the
        // sums are checked.
        let entry = |table: u32, index: usize, width: u32, what| {
            table
                .checked_add(index as u32 * width)
                .ok_or(PeError::BadRva(what))
        };
        for index in 0..name_count {
            let name_rva = self.u32_at(
                entry(names, index, 4, "export name table")?,
                "export name table",
            )?;
            let ordinal = usize::from(self.u16_at(
                entry(ordinals, index, 2, "export ordinal table")?,
                "export ordinal table",
            )?);
            if ordinal >= function_count {
                return Err(PeError::BadRva("export ordinal"));
            }
            let rva = self.u32_at(
                entry(functions, ordinal, 4, "export address table")?,
                "export address table",
            )?;
            exports.push(ExportedSymbol {
                name: self.name(name_rva, "export name")?,
                rva,
            });
        }
        Ok(exports)
    }

    /// `length` bytes at `rva`, from the headers or one section's raw data.
    fn slice(&self, rva: u32, length: usize, what: &'static str) -> Result<&'a [u8], PeError> {
        let offset = self.offset(rva, length).ok_or(PeError::BadRva(what))?;
        self.bytes
            .get(offset..offset + length)
            .ok_or(PeError::BadRva(what))
    }

    fn offset(&self, rva: u32, length: usize) -> Option<usize> {
        let rva = rva as usize;
        let end = rva.checked_add(length)?;
        if end <= self.size_of_headers as usize {
            return Some(rva);
        }
        self.sections.iter().find_map(|section| {
            let start = section.virtual_address as usize;
            let delta = rva.checked_sub(start)?;
            let span = section.virtual_size.max(section.raw_size) as usize;
            if end > start.checked_add(span)?
                || delta.checked_add(length)? > section.raw_size as usize
            {
                return None;
            }
            (section.raw_offset as usize).checked_add(delta)
        })
    }

    fn u16_at(&self, rva: u32, what: &'static str) -> Result<u16, PeError> {
        let bytes = self.slice(rva, 2, what)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn u32_at(&self, rva: u32, what: &'static str) -> Result<u32, PeError> {
        let bytes = self.slice(rva, 4, what)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn u64_at(&self, rva: u32, what: &'static str) -> Result<u64, PeError> {
        let bytes = self.slice(rva, 8, what)?;
        let mut word = [0u8; 8];
        word.copy_from_slice(bytes);
        Ok(u64::from_le_bytes(word))
    }

    /// A NUL-terminated printable ASCII name of 1 to [`MAX_NAME_BYTES`]
    /// bytes at `rva`, inside one region of the image.
    fn name(&self, rva: u32, what: &'static str) -> Result<String, PeError> {
        let start = self.offset(rva, 1).ok_or(PeError::BadRva(what))?;
        let region_end = self.region_end(rva, start);
        let available = self
            .bytes
            .get(start..region_end.min(self.bytes.len()))
            .ok_or(PeError::BadRva(what))?;
        let window = &available[..available.len().min(MAX_NAME_BYTES + 1)];
        let length = window
            .iter()
            .position(|&byte| byte == 0)
            .ok_or(PeError::BadName(what))?;
        let name = &window[..length];
        if name.is_empty() || !name.iter().all(|byte| byte.is_ascii_graphic()) {
            return Err(PeError::BadName(what));
        }
        Ok(String::from_utf8_lossy(name).into_owned())
    }

    /// The file offset just past the region (headers or one section's raw
    /// data) holding `rva`, whose file offset is `start`.
    fn region_end(&self, rva: u32, start: usize) -> usize {
        if (rva as usize) < self.size_of_headers as usize {
            return self.size_of_headers as usize;
        }
        self.sections
            .iter()
            .find(|section| {
                let base = section.virtual_address;
                rva >= base && rva - base < section.raw_size
            })
            .map_or(start, |section| {
                (section.raw_offset as usize).saturating_add(section.raw_size as usize)
            })
    }
}

fn read_u16(bytes: &[u8], at: usize) -> Option<u16> {
    let slice = bytes.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32(bytes: &[u8], at: usize) -> Option<u32> {
    let slice = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_small_and_wrong_headers() {
        assert_eq!(
            Image::parse(b"").unwrap_err(),
            PeError::Truncated("DOS header")
        );
        assert_eq!(
            Image::parse(b"ZM\0\0").unwrap_err(),
            PeError::BadSignature("DOS")
        );
        let mut bytes = vec![0u8; 0x80];
        bytes[0] = b'M';
        bytes[1] = b'Z';
        bytes[0x3c] = 0x40;
        assert_eq!(
            Image::parse(&bytes).unwrap_err(),
            PeError::BadSignature("PE")
        );
        bytes[0x3c] = 0xff;
        assert_eq!(
            Image::parse(&bytes).unwrap_err(),
            PeError::Truncated("PE signature")
        );
    }

    #[test]
    fn offsets_never_overflow() {
        let image = Image {
            bytes: &[0u8; 16],
            machine: 0,
            characteristics: 0,
            size_of_headers: 16,
            directories: Vec::new(),
            sections: vec![Section {
                name: ".x".into(),
                virtual_address: u32::MAX - 4,
                virtual_size: u32::MAX,
                raw_offset: u32::MAX,
                raw_size: u32::MAX,
            }],
        };
        assert!(image.slice(u32::MAX, 8, "x").is_err());
        assert!(image.slice(u32::MAX - 2, 4, "x").is_err());
        assert!(image.name(u32::MAX - 1, "x").is_err());
        assert!(image.section_data(".x").is_err());
    }
}
