//! Static load mappings for ELF and Mach-O. Virtual addresses are link-time
//! addresses, and file offsets always refer to the original snapshot.

mod elf;
mod macho;
pub mod symbols;

use crate::cancellation::{Cancellation, Cancelled};
use serde::{Deserialize, Serialize};

const MAX_LOAD_COMMANDS: usize = 8192;
const MAX_SEGMENTS: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Format {
    Pe,
    Elf,
    MachO,
    MachOUniversal,
    Unknown,
}

impl Format {
    pub(crate) fn detect(bytes: &[u8]) -> Self {
        match bytes {
            [b'M', b'Z', ..] => Self::Pe,
            [0x7f, b'E', b'L', b'F', ..] => Self::Elf,
            [0xfe, 0xed, 0xfa, 0xce | 0xcf, ..] | [0xce | 0xcf, 0xfa, 0xed, 0xfe, ..] => {
                Self::MachO
            }
            [0xca, 0xfe, 0xba, 0xbe | 0xbf, ..] => Self::MachOUniversal,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ByteOrder {
    Little,
    Big,
}

impl ByteOrder {
    fn from_big(big: bool) -> Self {
        if big { Self::Big } else { Self::Little }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Executable,
    SharedObject,
    Bundle,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Architecture {
    X86,
    X86_64,
    Arm,
    Arm64,
    RiscV,
    PowerPc,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FileSpan {
    pub offset: u64,
    pub length: u64,
}

impl FileSpan {
    fn end(&self) -> Option<u64> {
        self.offset.checked_add(self.length)
    }

    pub(crate) fn bytes<'a>(&self, bytes: &'a [u8]) -> Option<&'a [u8]> {
        bytes.get(usize::try_from(self.offset).ok()?..usize::try_from(self.end()?).ok()?)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Segment {
    pub name: Option<String>,
    /// Zero-based index in the original program header or load command table.
    pub index: usize,
    pub virtual_address: u64,
    pub memory_size: u64,
    /// Address of the first file byte, accounting for high-VM Mach-O mappings.
    pub backed_address: u64,
    pub file: FileSpan,
    pub readable: bool,
    pub writable: bool,
    pub executable: bool,
}

impl Segment {
    fn virtual_end(&self) -> Option<u64> {
        self.virtual_address.checked_add(self.memory_size)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Image {
    format: Format,
    kind: Kind,
    architecture: Architecture,
    machine: u32,
    machine_subtype: Option<u32>,
    address_bits: u8,
    byte_order: ByteOrder,
    file: FileSpan,
    entry: Option<u64>,
    segments: Vec<Segment>,
}

impl Image {
    pub fn format(&self) -> Format {
        self.format
    }

    pub fn kind(&self) -> Kind {
        self.kind
    }

    pub fn architecture(&self) -> Architecture {
        self.architecture
    }

    pub fn machine(&self) -> u32 {
        self.machine
    }

    pub fn machine_subtype(&self) -> Option<u32> {
        self.machine_subtype
    }

    pub fn address_bits(&self) -> u8 {
        self.address_bits
    }

    pub fn byte_order(&self) -> ByteOrder {
        self.byte_order
    }

    pub fn file_span(&self) -> &FileSpan {
        &self.file
    }

    pub fn entry(&self) -> Option<u64> {
        self.entry
    }

    pub fn segments(&self) -> &[Segment] {
        &self.segments
    }

    /// Translate one nonempty range fully backed by the same load mapping.
    /// Holes, zero-fill, and ranges straddling mappings return `None`.
    pub fn file_span_at(&self, address: u64, length: u64) -> Option<FileSpan> {
        let (segment, displacement) = self.backing_at(address, length)?;
        Some(FileSpan {
            offset: segment.file.offset.checked_add(displacement)?,
            length,
        })
    }

    /// Translate a range only if exactly one mapping owns all of its bytes.
    /// Even a partially overlapping file alias makes the answer ambiguous.
    pub fn address_at(&self, file_offset: u64, length: u64) -> Option<u64> {
        let end = file_offset.checked_add(length)?;
        if length == 0 {
            return None;
        }
        let mut hits = self.segments.iter().filter(|segment| {
            segment.file.length != 0
                && segment.file.offset < end
                && segment.file.end().is_some_and(|right| file_offset < right)
        });
        let segment = hits.next()?;
        if hits.next().is_some() || end > segment.file.end()? {
            return None;
        }
        segment
            .backed_address
            .checked_add(file_offset.checked_sub(segment.file.offset)?)
    }

    fn backing_at(&self, address: u64, length: u64) -> Option<(&Segment, u64)> {
        if length == 0 {
            return None;
        }
        self.segments.iter().find_map(|segment| {
            let displacement = address.checked_sub(segment.backed_address)?;
            (displacement.checked_add(length)? <= segment.file.length)
                .then_some((segment, displacement))
        })
    }

    fn validate(mut self) -> Result<Self, Error> {
        if self.segments.is_empty() {
            return Err(Error::Invalid("no loadable segments"));
        }
        if self.segments.len() > MAX_SEGMENTS {
            return Err(Error::Limit("too many loadable segments"));
        }
        let file_end = self
            .file
            .end()
            .ok_or(Error::Invalid("invalid image file range"))?;
        for segment in &self.segments {
            let vm_end = segment
                .virtual_end()
                .ok_or(Error::Invalid("virtual segment range overflows"))?;
            if self.address_bits == 32 && vm_end > (1_u64 << 32) {
                return Err(Error::Invalid(
                    "segment extends outside its 32-bit address space",
                ));
            }
            let backed_end = segment.backed_address.checked_add(segment.file.length);
            if segment.backed_address < segment.virtual_address
                || backed_end.is_none_or(|end| end > vm_end)
            {
                return Err(Error::Invalid(
                    "file-backed bytes exceed the virtual segment range",
                ));
            }
            if segment.file.length != 0
                && (segment.file.offset < self.file.offset
                    || segment.file.end().is_none_or(|end| end > file_end))
            {
                return Err(Error::Invalid(
                    "segment file range extends outside its image",
                ));
            }
        }
        self.segments.retain(|segment| segment.memory_size != 0);
        self.segments.sort_by_key(|segment| segment.virtual_address);
        if self.segments.is_empty() {
            return Err(Error::Invalid("no nonempty loadable segments"));
        }
        if self.segments.windows(2).any(|pair| {
            pair[0]
                .virtual_end()
                .is_none_or(|end| end > pair[1].virtual_address)
        }) {
            return Err(Error::Invalid("overlapping virtual segment ranges"));
        }
        if self.entry.is_some_and(|entry| {
            !self
                .backing_at(entry, 1)
                .is_some_and(|(segment, _)| segment.executable)
        }) {
            return Err(Error::Invalid(
                "entry is outside file-backed executable bytes",
            ));
        }
        Ok(self)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PortableImages {
    format: Format,
    images: Vec<Image>,
}

impl PortableImages {
    pub fn format(&self) -> Format {
        self.format
    }

    /// Thin files have one image. Universal files retain their table order,
    /// and callers select a slice explicitly using its index or CPU identity.
    pub fn images(&self) -> &[Image] {
        &self.images
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("malformed portable image: {0}")]
    Invalid(&'static str),
    #[error("unsupported portable image: {0}")]
    Unsupported(&'static str),
    #[error("portable image exceeds analysis limits: {0}")]
    Limit(&'static str),
    #[error(transparent)]
    Reader(#[from] object::read::Error),
    #[error("Static analysis was canceled.")]
    Cancelled,
}

impl From<Cancelled> for Error {
    fn from(_: Cancelled) -> Self {
        Self::Cancelled
    }
}

pub(crate) fn load(
    bytes: &[u8],
    format: Format,
    cancel: Cancellation<'_>,
) -> Result<Option<Result<PortableImages, Error>>, Cancelled> {
    cancel.check()?;
    let file = FileSpan {
        offset: 0,
        length: bytes.len() as u64,
    };
    let images = match format {
        Format::Elf => elf::parse(bytes, file, cancel).map(|image| vec![image]),
        Format::MachO => macho::parse(bytes, file, cancel).map(|image| vec![image]),
        Format::MachOUniversal => macho::parse_universal(bytes, cancel),
        Format::Pe | Format::Unknown => return Ok(None),
    };
    if matches!(images, Err(Error::Cancelled)) {
        return Err(Cancelled);
    }
    Ok(Some(images.map(|images| PortableImages { format, images })))
}
