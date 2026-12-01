//! A common static address map over pinned program bytes.

mod pe;
mod portable;
mod raw;
mod recovered;

use crate::analysis::AnalysisSnapshot;
use crate::arch::ArchId;
use crate::cancellation::{Cancellation, Cancelled};
use crate::disasm::{self, CodeRegion, DisassemblyLimits, DisassemblyResult};
use crate::image::{self, ByteOrder, FileSpan};
use sha2::{Digest, Sha256};

pub use raw::RawSpec;

const MAX_FUNCTION_STARTS: usize = 1_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Pe,
    Elf,
    MachO,
    Raw,
    Recovered,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Permissions {
    pub read: bool,
    pub write: bool,
    pub execute: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Origin {
    PeHeaders,
    PeSection(usize),
    ElfLoad(usize),
    MachOSegment(usize),
    Raw,
    Recovered { sha256: String, mapping: usize },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Coverage {
    FileBacked,
    ZeroFilled,
    Unavailable,
}

#[derive(Clone, Copy)]
enum Backing<'a> {
    File { offset: u64, bytes: &'a [u8] },
    ZeroFilled,
    Unavailable,
}

/// A contiguous range with uniform permissions and backing.
pub struct MappedRange<'a> {
    pub va: u64,
    pub size: u64,
    pub perms: Permissions,
    pub origin: Origin,
    backing: Backing<'a>,
}

impl std::fmt::Debug for MappedRange<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MappedRange")
            .field("va", &self.va)
            .field("size", &self.size)
            .field("perms", &self.perms)
            .field("origin", &self.origin)
            .field("coverage", &self.coverage())
            .field("file_span", &self.file_span())
            .finish()
    }
}

impl<'a> MappedRange<'a> {
    pub fn coverage(&self) -> Coverage {
        match self.backing {
            Backing::File { .. } => Coverage::FileBacked,
            Backing::ZeroFilled => Coverage::ZeroFilled,
            Backing::Unavailable => Coverage::Unavailable,
        }
    }

    /// The absolute file span in the original snapshot, including for a slice.
    pub fn file_span(&self) -> Option<FileSpan> {
        let Backing::File { offset, bytes } = self.backing else {
            return None;
        };
        Some(FileSpan {
            offset,
            length: bytes.len() as u64,
        })
    }

    pub fn file_bytes(&self) -> Option<&'a [u8]> {
        match self.backing {
            Backing::File { bytes, .. } => Some(bytes),
            _ => None,
        }
    }

    fn end(&self) -> u64 {
        self.va + self.size
    }
}

struct Segment {
    va: u64,
    size: u64,
    perms: Permissions,
    origin: Origin,
}

impl Segment {
    fn append<'a>(
        self,
        ranges: &mut Vec<MappedRange<'a>>,
        file: Option<(u64, u64, &'a [u8])>,
        missing: Backing<'a>,
    ) -> Result<(), LoadError> {
        let end = self
            .va
            .checked_add(self.size)
            .ok_or(LoadError::Mapping("segment address overflows"))?;
        let mut add = |start: u64, end: u64, backing| {
            if start < end {
                ranges.push(MappedRange {
                    va: start,
                    size: end - start,
                    perms: self.perms,
                    origin: self.origin.clone(),
                    backing,
                });
            }
        };
        if let Some((base, offset, bytes)) = file {
            let length = bytes.len() as u64;
            let backed_end = base
                .checked_add(length)
                .filter(|&file_end| self.va <= base && file_end <= end)
                .ok_or(LoadError::Mapping("file backing exceeds its segment"))?;
            offset
                .checked_add(length)
                .ok_or(LoadError::Mapping("file backing offset overflows"))?;
            add(self.va, base, missing);
            add(base, backed_end, Backing::File { offset, bytes });
            add(backed_end, end, missing);
        } else {
            add(self.va, end, missing);
        }
        Ok(())
    }
}

#[derive(Debug)]
pub struct MemoryMap<'a> {
    ranges: Vec<MappedRange<'a>>,
}

impl<'a> MemoryMap<'a> {
    fn new(mut ranges: Vec<MappedRange<'a>>, address_bits: u8) -> Result<Self, LoadError> {
        if ranges.is_empty() {
            return Err(LoadError::Mapping("image has no nonempty mapped ranges"));
        }
        ranges.sort_unstable_by_key(|range| range.va);
        if address_bits == 32 && ranges.last().is_some_and(|range| range.end() > 1u64 << 32) {
            return Err(LoadError::Mapping(
                "range extends beyond the 32-bit address space",
            ));
        }
        if ranges.windows(2).any(|pair| pair[0].end() > pair[1].va) {
            return Err(LoadError::Mapping("virtual ranges overlap"));
        }
        Ok(Self { ranges })
    }

    pub fn ranges(&self) -> &[MappedRange<'a>] {
        &self.ranges
    }

    pub fn range_at(&self, va: u64) -> Option<&MappedRange<'a>> {
        let index = self.ranges.partition_point(|range| range.va <= va);
        let range = self.ranges.get(index.checked_sub(1)?)?;
        (va < range.end()).then_some(range)
    }

    /// Borrow a nonempty range fully backed by one file mapping.
    pub fn bytes(&self, va: u64, len: usize) -> Option<&'a [u8]> {
        if len == 0 {
            return None;
        }
        let range = self.range_at(va)?;
        let offset = usize::try_from(va - range.va).ok()?;
        range.file_bytes()?.get(offset..offset.checked_add(len)?)
    }

    pub fn code_regions(&self) -> Vec<CodeRegion<'a>> {
        self.ranges
            .iter()
            .filter(|range| range.perms.execute)
            .filter_map(|range| {
                Some(CodeRegion {
                    base: range.va,
                    bytes: range.file_bytes()?,
                })
            })
            .collect()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeedSource {
    Entry,
    Explicit,
    Export,
    TlsCallback,
    GuardCf,
    Unwind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FunctionSeed {
    pub va: u64,
    pub sources: Vec<SeedSource>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Symbol {
    pub name: String,
    pub va: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum BindingSource {
    ImportTable,
    DelayImport,
    Capture,
    Reconstructed,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ImportBinding {
    pub slot_va: u64,
    pub library: String,
    pub symbol: String,
    pub target_va: Option<u64>,
    pub source: BindingSource,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ExportTarget {
    Code(u64),
    Data(u64),
    Forwarder(Option<String>),
    Unbacked(u64),
}

#[derive(Debug, PartialEq, Eq)]
pub struct Export {
    pub names: Vec<String>,
    pub ordinal: Option<u32>,
    pub target: ExportTarget,
}

#[derive(Debug, PartialEq, Eq)]
pub struct UnwindRange {
    pub start: u64,
    pub end: u64,
}

#[derive(Debug)]
pub struct Program<'a> {
    pub sample_sha256: String,
    pub format: Format,
    pub arch: ArchId,
    pub address_bits: u8,
    pub byte_order: ByteOrder,
    pub image_base: u64,
    pub entry: Option<u64>,
    pub map: MemoryMap<'a>,
    pub seeds: Vec<FunctionSeed>,
    pub symbols: Vec<Symbol>,
    pub bindings: Vec<ImportBinding>,
    pub exports: Vec<Export>,
    pub unwind: Vec<UnwindRange>,
    pub diagnostics: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    #[error(transparent)]
    Cancelled(#[from] Cancelled),
    #[error(transparent)]
    Portable(#[from] image::Error),
    #[error("invalid PE: {0}")]
    Pe(String),
    #[error("portable image index {0} is unavailable")]
    Slice(usize),
    #[error("unsupported program architecture or address width")]
    Architecture,
    #[error("disassembly is unavailable for {0:?} byte order")]
    ByteOrder(ByteOrder),
    #[error("invalid program mapping: {0}")]
    Mapping(&'static str),
    #[error("entry {0:#x} has no complete, aligned executable instruction backing")]
    Entry(u64),
}

/// A loader can borrow bytes for the entire lifetime of its program view.
pub trait Loader {
    fn load<'a>(&self, bytes: &'a [u8], cancel: Cancellation<'_>)
    -> Result<Program<'a>, LoadError>;
}

impl<'a> Program<'a> {
    pub fn from_pe(
        snapshot: &'a AnalysisSnapshot,
        cancel: Cancellation<'_>,
    ) -> Result<Self, LoadError> {
        pe::load(snapshot, cancel)
    }

    pub fn from_portable(
        snapshot: &'a AnalysisSnapshot,
        image_index: usize,
        cancel: Cancellation<'_>,
    ) -> Result<Self, LoadError> {
        portable::load(snapshot, image_index, cancel)
    }

    pub fn from_raw(
        bytes: &'a [u8],
        spec: &RawSpec,
        cancel: Cancellation<'_>,
    ) -> Result<Self, LoadError> {
        spec.load(bytes, cancel)
    }

    pub fn from_recovered(
        snapshot: &'a crate::recovered::Snapshot,
        cancel: Cancellation<'_>,
    ) -> Result<Self, LoadError> {
        recovered::load(snapshot, cancel)
    }

    fn new(
        sample_sha256: String,
        format: Format,
        arch: ArchId,
        byte_order: ByteOrder,
        image_base: u64,
        ranges: Vec<MappedRange<'a>>,
    ) -> Result<Self, LoadError> {
        let address_bits = (arch.address_bytes() * 8) as u8;
        Ok(Self {
            sample_sha256,
            format,
            arch,
            address_bits,
            byte_order,
            image_base,
            entry: None,
            map: MemoryMap::new(ranges, address_bits)?,
            seeds: Vec::new(),
            symbols: Vec::new(),
            bindings: Vec::new(),
            exports: Vec::new(),
            unwind: Vec::new(),
            diagnostics: Vec::new(),
        })
    }

    pub fn rva(&self, va: u64) -> Option<u64> {
        va.checked_sub(self.image_base)
    }

    fn valid_entry(&self, va: u64) -> bool {
        let alignment = if self.arch == ArchId::Aarch64 { 4 } else { 1 };
        va.is_multiple_of(alignment as u64)
            && self
                .map
                .range_at(va)
                .is_some_and(|range| range.perms.execute)
            && self.map.bytes(va, alignment).is_some()
    }

    pub fn disassemble(
        &self,
        entries: &[u64],
        limits: DisassemblyLimits,
        cancel: Cancellation<'_>,
    ) -> Result<DisassemblyResult, LoadError> {
        cancel.check()?;
        // A64 instruction fetch is little-endian in either data mode.
        if self.arch != ArchId::Aarch64 && self.byte_order != ByteOrder::Little {
            return Err(LoadError::ByteOrder(self.byte_order));
        }
        let regions = self.map.code_regions();
        let decoded = match self.arch {
            ArchId::X86_32 | ArchId::X86_64 => disasm::disassemble_regions_cancellable(
                &regions,
                entries,
                u32::from(self.arch.address_bytes() * 8),
                limits,
                cancel,
            )?,
            ArchId::Aarch64 => {
                disasm::disassemble_arm64_regions(&regions, entries, limits, cancel)?
            }
        };
        Ok(decoded)
    }
}

fn sample_sha256(bytes: &[u8], cancel: Cancellation<'_>) -> Result<String, Cancelled> {
    let mut digest = Sha256::new();
    for chunk in bytes.chunks(1024 * 1024) {
        cancel.check()?;
        digest.update(chunk);
    }
    cancel.check()?;
    Ok(format!("{:x}", digest.finalize()))
}
