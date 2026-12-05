//! Dependency-free PE reader. Direct port of `aletheia/pe.py`.
//!
//! Parses everything downstream analysis (detect, disasm, imports, decompile)
//! needs: headers + section table with per-section entropy + import table walk
//! + entry-point-to-section resolution.
//!
//! Correctness contract: for every real PE on disk the parsed shape must match
//! `pe.parse_bytes()` from the Python side field-for-field. Tests below spot-
//! check this; `tests/parity_notepad.rs` cross-checks deterministic shared fixtures.
//!
//! Design pillars (same as Python):
//! - Fails closed on hostile input. Every parser returns `Result` with a
//!   typed error; never panics on garbage bytes.
//! - No external PE crates. We own the layout knowledge, exactly like the
//!   Python side does.

use crate::cancellation::{Cancellation, Cancelled};
use serde::{Deserialize, Serialize};

pub mod codeview;
pub mod cxx_eh;
pub mod function_catalog;
mod image;
pub mod metadata;
pub mod seh;
pub mod unwind;

// ---------------------------------------------------------------------------
// PeInfo + Section public shapes
// ---------------------------------------------------------------------------

/// A parsed PE file. Mirrors `PEInfo` on the Python side.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeInfo {
    pub ok: bool,
    pub error: Option<String>,
    pub arch: String,
    pub is_dll: bool,
    pub is_dotnet: bool,
    pub entry_rva: u32,
    pub image_base: u64,
    #[serde(default)]
    pub size_of_image: u32,
    #[serde(default)]
    pub size_of_headers: u32,
    pub machine: u16,
    pub n_sections: u16,

    // Extended fields (added for the Rust port; also on Python's PEInfo).
    pub sections: Vec<Section>,
    /// Name of the section containing `entry_rva`, or None when out of bounds.
    pub entry_section: Option<String>,
    /// DLL names referenced by the import table (lower-cased or as-declared).
    pub import_dlls: Vec<String>,
    /// Total imported function count across all DLLs.
    pub import_func_count: u32,
    /// Shannon entropy over the whole file (informational; sections carry
    /// per-section entropy which the detect layer uses).
    pub overall_entropy: f64,
}

/// One section from the section table. Mirrors `Section` on the Python side.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Section {
    pub name: String,
    pub vaddr: u32,
    pub vsize: u32,
    pub raw_ptr: u32,
    pub raw_size: u32,
    pub entropy: f64,
    pub readable: bool,
    pub writable: bool,
    pub executable: bool,
}

impl Section {
    /// Rendered flag string: `R-X`, `RW-`, `RWX`, etc. Same convention as
    /// Python's `Section.flags`.
    pub fn flags(&self) -> String {
        let mut s = String::with_capacity(3);
        s.push(if self.readable { 'R' } else { '-' });
        s.push(if self.writable { 'W' } else { '-' });
        s.push(if self.executable { 'X' } else { '-' });
        s
    }

    /// True iff `rva` is inside the section's virtual-or-raw extent.
    /// This does not imply that the address has file backing.
    pub fn contains_rva(&self, rva: u32) -> bool {
        rva >= self.vaddr && (rva as u64) < self.vaddr as u64 + self.vsize.max(self.raw_size) as u64
    }
}

impl PeInfo {
    fn err(msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            error: Some(msg.into()),
            arch: String::new(),
            is_dll: false,
            is_dotnet: false,
            entry_rva: 0,
            image_base: 0,
            size_of_image: 0,
            size_of_headers: 0,
            machine: 0,
            n_sections: 0,
            sections: Vec::new(),
            entry_section: None,
            import_dlls: Vec::new(),
            import_func_count: 0,
            overall_entropy: 0.0,
        }
    }
}

// ---------------------------------------------------------------------------
// Error type
// ---------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum PeError {
    #[error(transparent)]
    Cancelled(#[from] crate::cancellation::Cancelled),
    #[error("input too short for MZ header")]
    TooShort,
    #[error("no MZ signature at offset 0")]
    NoMz,
    #[error("no PE signature at e_lfanew ({0:#x})")]
    NoPe(u32),
    #[error("optional-header magic {0:#x} is neither PE32 nor PE32+")]
    BadOptMagic(u16),
    #[error("e_lfanew {0:#x} is implausible")]
    BadELfanew(u32),
    #[error("truncated declared optional header")]
    TruncatedOptional,
    #[error("data directories exceed declared optional header")]
    BadDirectoryCount,
    #[error("implausible section count: {0}")]
    BadSectionCount(u16),
    #[error("section table runs past EOF")]
    TruncatedSections,
    #[error("declared headers run past EOF")]
    TruncatedHeaders,
    #[error("section table exceeds declared headers")]
    BadHeaderSize,
    #[error("declared headers exceed image size")]
    HeadersOutsideImage,
    #[error("section {0} raw data runs past EOF")]
    BadSectionRaw(usize),
    #[error("section {0} virtual range overflows RVA space")]
    BadSectionVirtual(usize),
    #[error("section {0} exceeds declared image size")]
    BadImageSize(usize),
}

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

const PE32: u16 = 0x10B;
const PE32_PLUS: u16 = 0x20B;
const CHARACTERISTIC_DLL: u16 = 0x2000;
const MAX_SECTIONS: u16 = 96;
const MAX_IMPORT_DLLS: u32 = 4096;
const MAX_THUNKS: u32 = 100_000;
const MAX_X64_FUNCTION_RECORDS: usize = 65_536;

// Section characteristic bits (IMAGE_SCN_*).
const SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const SCN_MEM_READ: u32 = 0x4000_0000;
const SCN_MEM_WRITE: u32 = 0x8000_0000;

// ---------------------------------------------------------------------------
// Public entry points
// ---------------------------------------------------------------------------

/// Parse a PE from a byte slice. Fails closed on hostile input.
pub fn parse_bytes(data: &[u8]) -> PeInfo {
    parse_bytes_cancellable(data, Cancellation::NEVER).expect("cancellation is disabled")
}

pub fn parse_bytes_cancellable(data: &[u8], cancel: Cancellation<'_>) -> Result<PeInfo, Cancelled> {
    match parse_bytes_inner(data, cancel) {
        Ok(info) => Ok(info),
        Err(PeError::Cancelled(error)) => Err(error),
        Err(error) => Ok(PeInfo::err(error.to_string())),
    }
}

/// Read a file, parse it.
pub fn parse<P: AsRef<std::path::Path>>(path: P) -> std::io::Result<PeInfo> {
    let data = std::fs::read(path)?;
    Ok(parse_bytes(&data))
}

// ---------------------------------------------------------------------------
// Core parser
// ---------------------------------------------------------------------------

fn parse_bytes_inner(data: &[u8], cancel: Cancellation<'_>) -> Result<PeInfo, PeError> {
    cancel.check()?;
    if data.len() < 0x40 {
        return Err(PeError::TooShort);
    }
    if &data[0..2] != b"MZ" {
        return Err(PeError::NoMz);
    }
    let e_lfanew = u32_le(data, 0x3C);
    let pe_off = e_lfanew as usize;
    if pe_off.checked_add(24).is_none_or(|end| end > data.len()) {
        return Err(PeError::BadELfanew(e_lfanew));
    }
    if &data[pe_off..pe_off + 4] != b"PE\0\0" {
        return Err(PeError::NoPe(e_lfanew));
    }
    let coff = pe_off + 4;
    let machine = u16_le(data, coff);
    let n_sections = u16_le(data, coff + 2);
    let opt_size = u16_le(data, coff + 16) as usize;
    let characteristics = u16_le(data, coff + 18);
    let opt = coff + 20;
    // Read from the declared header slice, never from adjacent sections even
    // when the physical file is long enough to satisfy an unchecked read.
    let opt_end = opt
        .checked_add(opt_size)
        .ok_or(PeError::TruncatedOptional)?;
    let optional = data.get(opt..opt_end).ok_or(PeError::TruncatedOptional)?;
    if optional.len() < 2 {
        return Err(PeError::TruncatedOptional);
    }
    let magic = u16_le(optional, 0);
    let is_pe32_plus = match magic {
        PE32 => false,
        PE32_PLUS => true,
        _ => return Err(PeError::BadOptMagic(magic)),
    };
    let dd_start = if is_pe32_plus { 112 } else { 96 };
    if optional.len() < dd_start {
        return Err(PeError::TruncatedOptional);
    }
    let entry_rva = u32_le(optional, 16);
    let image_base = if is_pe32_plus {
        u64_le(optional, 24)
    } else {
        u32_le(optional, 28) as u64
    };
    let size_of_image = u32_le(optional, 56);
    let size_of_headers = u32_le(optional, 60);
    if size_of_headers as usize > data.len() {
        return Err(PeError::TruncatedHeaders);
    }
    if size_of_image != 0 && size_of_headers > size_of_image {
        return Err(PeError::HeadersOutsideImage);
    }
    let num_dd = u32_le(optional, dd_start - 4) as usize;
    if num_dd > (optional.len() - dd_start) / 8 {
        return Err(PeError::BadDirectoryCount);
    }
    let is_dotnet = num_dd > 14
        && u32_le(optional, dd_start + 14 * 8) != 0
        && u32_le(optional, dd_start + 14 * 8 + 4) != 0;
    if !(1..=MAX_SECTIONS).contains(&n_sections) {
        return Err(PeError::BadSectionCount(n_sections));
    }
    let section_end = opt_end
        .checked_add(n_sections as usize * 40)
        .ok_or(PeError::TruncatedSections)?;
    if section_end > data.len() {
        return Err(PeError::TruncatedSections);
    }
    if size_of_headers != 0 && section_end > size_of_headers as usize {
        return Err(PeError::BadHeaderSize);
    }
    let sections = parse_sections(data, opt_end, n_sections, size_of_image, cancel)?;
    let entry_section = sections
        .iter()
        .find(|s| s.contains_rva(entry_rva))
        .map(|s| s.name.clone());
    let (import_dlls, import_func_count) = if num_dd > 1 {
        let imp_rva = u32_le(optional, dd_start + 8);
        let imp_size = u32_le(optional, dd_start + 12);
        if imp_rva != 0 && imp_size != 0 {
            parse_imports(
                data,
                &sections,
                size_of_headers,
                imp_rva,
                imp_size,
                is_pe32_plus,
            )
        } else {
            (Vec::new(), 0)
        }
    } else {
        (Vec::new(), 0)
    };
    let arch = match machine {
        0x8664 => "x64".to_string(),
        0x14C => "x86".to_string(),
        0xAA64 => "arm64".to_string(),
        0x0200 => "ia64".to_string(),
        m => format!("machine_{:04x}", m),
    };
    Ok(PeInfo {
        ok: true,
        error: None,
        arch,
        is_dll: characteristics & CHARACTERISTIC_DLL != 0,
        is_dotnet,
        entry_rva,
        image_base,
        size_of_image,
        size_of_headers,
        machine,
        n_sections,
        sections,
        entry_section,
        import_dlls,
        import_func_count,
        overall_entropy: shannon_entropy_cancellable(data, cancel)?,
    })
}

fn parse_sections(
    data: &[u8],
    table_off: usize,
    n_sections: u16,
    size_of_image: u32,
    cancel: Cancellation<'_>,
) -> Result<Vec<Section>, PeError> {
    let mut out = Vec::with_capacity(n_sections as usize);
    // The entire table has been checked before this function is called.
    for i in 0..n_sections as usize {
        let off = table_off + i * 40;
        let mut name = section_name(&data[off..off + 8]);
        if name.is_empty() {
            name = format!("sect{}", i);
        }
        let vsize = u32_le(data, off + 8);
        let vaddr = u32_le(data, off + 12);
        let raw_size = u32_le(data, off + 16);
        let raw_ptr = u32_le(data, off + 20);
        let characteristics = u32_le(data, off + 36);
        let raw_end = raw_ptr as u64 + raw_size as u64;
        if raw_size != 0 && (raw_ptr == 0 || raw_end > data.len() as u64) {
            return Err(PeError::BadSectionRaw(i));
        }
        if vaddr as u64 + vsize.max(raw_size) as u64 > 1u64 << 32 {
            return Err(PeError::BadSectionVirtual(i));
        }
        if size_of_image != 0 && vaddr as u64 + vsize as u64 > size_of_image as u64 {
            return Err(PeError::BadImageSize(i));
        }
        let entropy = if raw_size != 0 {
            shannon_entropy_cancellable(&data[raw_ptr as usize..raw_end as usize], cancel)?
        } else {
            0.0
        };
        out.push(Section {
            name,
            vaddr,
            vsize,
            raw_ptr,
            raw_size,
            entropy,
            readable: characteristics & SCN_MEM_READ != 0,
            writable: characteristics & SCN_MEM_WRITE != 0,
            executable: characteristics & SCN_MEM_EXECUTE != 0,
        });
    }
    Ok(out)
}

fn section_name(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    bytes[..end].iter().map(|&b| char::from(b)).collect()
}

/// File-backed executable range recorded in the x64 exception directory.
/// It can describe part of a function, and leaf functions may have no record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct X64FunctionRange {
    pub start_rva: u32,
    /// Exclusive end.
    pub end_rva: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct X64FunctionTable {
    pub ranges: Vec<X64FunctionRange>,
    pub warnings: Vec<String>,
    #[serde(skip)]
    pub(crate) records: Vec<unwind::RuntimeFunction>,
}

pub(crate) fn x64_function_table(data: &[u8], pe: &PeInfo) -> X64FunctionTable {
    // Called with metadata parsed from these same bytes. Keep the exported
    // PeInfo shape shared with Python and collect this evidence separately.
    let mut table = X64FunctionTable::default();
    if !pe.ok || pe.machine != 0x8664 {
        return table;
    }
    let optional = u32_le(data, 0x3c) as usize + 24;
    if u16_le(data, optional) != PE32_PLUS || u32_le(data, optional + 108) <= 3 {
        return table;
    }
    let directory = optional + 112 + 3 * 8;
    let rva = u32_le(data, directory);
    let size = u32_le(data, directory + 4) as usize;
    if rva == 0 && size == 0 {
        return table;
    }

    const RECORD_SIZE: usize = 12;
    let Some((start, _)) = rva_range(&pe.sections, pe.size_of_headers, rva, size, data.len())
        .filter(|_| rva.is_multiple_of(4) && size != 0 && size.is_multiple_of(RECORD_SIZE))
    else {
        table.warnings.push(
            "The x64 exception directory has an invalid size, alignment, or file mapping.".into(),
        );
        return table;
    };

    let mut skipped = 0;
    for record in data[start..start + size]
        .as_chunks::<RECORD_SIZE>()
        .0
        .iter()
        .take(MAX_X64_FUNCTION_RECORDS)
    {
        let start_rva = u32_le(record, 0);
        let end_rva = u32_le(record, 4);
        let unwind_rva = u32_le(record, 8);
        let executable_range = start_rva != 0
            && start_rva < end_rva
            && pe.sections.iter().any(|s| {
                s.executable && s.contains_rva(start_rva) && end_rva - s.vaddr <= s.raw_size
            });
        let valid_unwind = unwind_rva.is_multiple_of(4)
            && rva_range(&pe.sections, pe.size_of_headers, unwind_rva, 4, data.len()).is_some();
        if executable_range && valid_unwind {
            table.records.push(unwind::RuntimeFunction {
                range: X64FunctionRange { start_rva, end_rva },
                unwind_rva,
            });
        } else {
            skipped += 1;
        }
    }
    table.records.sort_unstable_by_key(|record| {
        (
            record.range.start_rva,
            record.range.end_rva,
            record.unwind_rva,
        )
    });
    table.records.dedup();
    table
        .ranges
        .extend(table.records.iter().map(|record| record.range));
    table.ranges.dedup();
    if skipped != 0 {
        table.warnings.push(format!(
            "Skipped {skipped} x64 exception records with invalid code ranges or unwind pointers."
        ));
    }
    if size / RECORD_SIZE > MAX_X64_FUNCTION_RECORDS {
        table.warnings.push(format!(
            "The x64 exception directory scan stopped at {MAX_X64_FUNCTION_RECORDS} records."
        ));
    }
    table
}

// ---------------------------------------------------------------------------
// Import table walk (data-dir index 1)
// ---------------------------------------------------------------------------

fn parse_imports(
    data: &[u8],
    sections: &[Section],
    size_of_headers: u32,
    imp_rva: u32,
    imp_size: u32,
    is_pe32_plus: bool,
) -> (Vec<String>, u32) {
    let mut dlls = Vec::new();
    let mut total = 0;
    visit_imports(
        data,
        sections,
        size_of_headers,
        (imp_rva, imp_size),
        is_pe32_plus,
        Cancellation::NEVER,
        |record| match record {
            ImportRecord::Library { name, .. } if !name.is_empty() => dlls.push(name.to_owned()),
            ImportRecord::Library { .. } | ImportRecord::LookupEnd(_) => {}
            ImportRecord::Thunk { .. } => total += 1,
        },
    )
    .expect("cancellation is disabled");
    (dlls, total)
}

enum ImportRecord<'a> {
    Library {
        name: &'a str,
        name_rva: u32,
        descriptor_rva: u32,
        bound_iat_fallback: bool,
    },
    Thunk {
        library: &'a str,
        lookup_rva: u32,
        slot: u32,
        entry: u64,
    },
    LookupEnd(u32),
}

#[derive(Default)]
struct ImportWalk {
    descriptor_terminator: Option<u32>,
    incomplete_lookups: usize,
}

fn visit_imports(
    data: &[u8],
    sections: &[Section],
    size_of_headers: u32,
    (imp_rva, imp_size): (u32, u32),
    is_pe32_plus: bool,
    cancel: Cancellation<'_>,
    mut visit: impl FnMut(ImportRecord<'_>),
) -> Result<ImportWalk, Cancelled> {
    let mut walk = ImportWalk::default();
    let mut scanned_thunks = 0;
    let step = if is_pe32_plus { 8 } else { 4 };
    for i in 0..MAX_IMPORT_DLLS.min(imp_size / 20) {
        cancel.check()?;
        let Some(desc_rva) = imp_rva.checked_add(i * 20) else {
            break;
        };
        let Some((off, _)) = rva_range(sections, size_of_headers, desc_rva, 20, data.len()) else {
            break;
        };
        let oft = u32_le(data, off);
        let ts = u32_le(data, off + 4);
        let fwd = u32_le(data, off + 8);
        let name_rva = u32_le(data, off + 12);
        let ft = u32_le(data, off + 16);
        if oft == 0 && ts == 0 && fwd == 0 && name_rva == 0 && ft == 0 {
            walk.descriptor_terminator = Some(desc_rva);
            break;
        }
        let library = rva_range(sections, size_of_headers, name_rva, 1, data.len())
            .map(|(name_off, end)| read_cstr(data, name_off, (end - name_off).min(256)))
            .unwrap_or_default();
        visit(ImportRecord::Library {
            name: &library,
            name_rva,
            descriptor_rva: desc_rva,
            bound_iat_fallback: oft == 0 && ts != 0,
        });
        let mut thunk_rva = if oft != 0 { oft } else { ft };
        let mut slot = ft;
        let mut terminated = false;
        // A global scan budget also counts terminators. Repeated descriptors
        // cannot multiply the per-array work into an unbounded import walk.
        while scanned_thunks < MAX_THUNKS {
            cancel.check()?;
            let Some((pos, _)) = rva_range(sections, size_of_headers, thunk_rva, step, data.len())
            else {
                break;
            };
            scanned_thunks += 1;
            let entry = if is_pe32_plus {
                u64_le(data, pos)
            } else {
                u32_le(data, pos) as u64
            };
            if entry == 0 {
                terminated = true;
                visit(ImportRecord::LookupEnd(thunk_rva));
                break;
            }
            visit(ImportRecord::Thunk {
                library: &library,
                lookup_rva: thunk_rva,
                slot,
                entry,
            });
            if slot != 0 {
                slot = slot.checked_add(step as u32).unwrap_or(0);
            }
            let Some(next) = thunk_rva.checked_add(step as u32) else {
                break;
            };
            thunk_rva = next;
        }
        walk.incomplete_lookups += usize::from(!terminated);
    }
    Ok(walk)
}

/// Loader-written IAT ranges. Delay imports and missing IAT bounds prevent
/// treating an arbitrary on-disk pointer slot as immutable.
pub(crate) fn loader_owned_pointer_range(data: &[u8], pe: &PeInfo) -> Option<std::ops::Range<u64>> {
    loader_pointer_range(data, pe, None)
}

/// Require one normal import write to this slot and no overlapping writes.
pub(crate) fn unique_loader_slot(data: &[u8], pe: &PeInfo, slot: u32) -> bool {
    loader_pointer_range(data, pe, Some(slot)).is_some()
}

fn loader_pointer_range(
    data: &[u8],
    pe: &PeInfo,
    required_slot: Option<u32>,
) -> Option<std::ops::Range<u64>> {
    if !pe.ok {
        return None;
    }
    let optional = u32_le(data, 0x3c) as usize + 24;
    let is_pe32_plus = u16_le(data, optional) == PE32_PLUS;
    let entries = optional + if is_pe32_plus { 112 } else { 96 };
    let count = u32_le(data, entries - 4);
    let directory = |index: u32| {
        if index < count {
            let offset = entries + index as usize * 8;
            (u32_le(data, offset), u32_le(data, offset + 4))
        } else {
            (0, 0)
        }
    };
    if directory(13) != (0, 0) {
        return None;
    }
    let (iat, size) = directory(12);
    if iat == 0 || size == 0 {
        return (required_slot.is_none() && directory(1) == (0, 0) && (iat, size) == (0, 0))
            .then_some(0..0);
    }
    let start = u64::from(iat);
    let end = u64::from(iat.checked_add(size)?);
    let (import_rva, import_size) = directory(1);
    let mut matches = 0;
    if (import_rva, import_size) != (0, 0) {
        let mut valid = import_rva != 0 && import_size >= 20;
        let width = if is_pe32_plus { 8 } else { 4 };
        let walk = visit_imports(
            data,
            &pe.sections,
            pe.size_of_headers,
            (import_rva, import_size),
            is_pe32_plus,
            Cancellation::NEVER,
            |record| {
                if let ImportRecord::Thunk { slot, .. } = record {
                    let slot = u64::from(slot);
                    valid &= slot >= start && slot + width <= end;
                    if let Some(required) = required_slot.map(u64::from)
                        && slot < required + width
                        && required < slot + width
                    {
                        valid &= slot == required;
                        matches += 1;
                    }
                }
            },
        )
        .expect("cancellation is disabled");
        if !valid || walk.descriptor_terminator.is_none() || walk.incomplete_lookups != 0 {
            return None;
        }
    }
    (required_slot.is_none() || matches == 1).then_some(start..end)
}

/// A writable section on the same Win64 page may share its protection.
pub(crate) fn has_writable_image_page(pe: &PeInfo, start: u64, end: u64) -> bool {
    const PAGE: u64 = 0x1000;
    let start = start & !(PAGE - 1);
    let end = end.div_ceil(PAGE) * PAGE;
    pe.sections.iter().any(|section| {
        let base = u64::from(section.vaddr);
        let extent = u64::from(section.vsize.max(section.raw_size));
        section.writable && extent != 0 && base < end && start < base + extent
    })
}

/// Resolve normal import slots referenced by the current instruction window.
/// Slot addresses are RVAs in the IAT, while symbols come from the lookup table.
pub(crate) fn resolve_import_slots(
    data: &[u8],
    pe: &PeInfo,
    wanted: &std::collections::BTreeSet<u32>,
) -> std::collections::BTreeMap<u32, (String, String)> {
    let mut resolved = std::collections::BTreeMap::new();
    if !pe.ok || wanted.is_empty() {
        return resolved;
    }
    // Called with metadata already parsed and bounds-checked from these bytes.
    let optional = u32_le(data, 0x3c) as usize + 24;
    let is_pe32_plus = u16_le(data, optional) == PE32_PLUS;
    let directory_start = optional + if is_pe32_plus { 112 } else { 96 };
    if u32_le(data, directory_start - 4) <= 1 {
        return resolved;
    }
    let import_rva = u32_le(data, directory_start + 8);
    let import_size = u32_le(data, directory_start + 12);
    let ordinal_bit = if is_pe32_plus { 1u64 << 63 } else { 1u64 << 31 };
    visit_imports(
        data,
        &pe.sections,
        pe.size_of_headers,
        (import_rva, import_size),
        is_pe32_plus,
        Cancellation::NEVER,
        |record| {
            let ImportRecord::Thunk {
                library,
                slot,
                entry,
                ..
            } = record
            else {
                return;
            };
            if library.is_empty()
                || !wanted.contains(&slot)
                || resolved.contains_key(&slot)
                || rva_range(
                    &pe.sections,
                    pe.size_of_headers,
                    slot,
                    if is_pe32_plus { 8 } else { 4 },
                    data.len(),
                )
                .is_none()
            {
                return;
            }
            let symbol = if entry & ordinal_bit != 0 {
                if entry & !(ordinal_bit | 0xffff) != 0 {
                    return;
                }
                format!("#{}", entry & 0xffff)
            } else {
                let Some((start, end)) = u32::try_from(entry).ok().and_then(|name_rva| {
                    rva_range(&pe.sections, pe.size_of_headers, name_rva, 3, data.len())
                }) else {
                    return;
                };
                let text = &data[start + 2..end.min(start + 258)];
                let Some(length) = text.iter().position(|&byte| byte == 0) else {
                    return;
                };
                if length == 0
                    || !text[..length]
                        .iter()
                        .all(|&byte| (0x20..=0x7e).contains(&byte))
                {
                    return;
                }
                String::from_utf8_lossy(&text[..length]).into_owned()
            };
            resolved.insert(slot, (library.to_owned(), symbol));
        },
    )
    .expect("cancellation is disabled");
    resolved
}

/// Translate an entire RVA range to file bytes and return its backing end.
/// Virtual zero-fill and bytes in adjacent sections/overlays are not backing.
pub(crate) fn rva_range(
    sections: &[Section],
    size_of_headers: u32,
    rva: u32,
    size: usize,
    data_len: usize,
) -> Option<(usize, usize)> {
    if rva == 0 || rva as u64 + size as u64 > 1u64 << 32 {
        return None;
    }
    if rva < size_of_headers {
        let end = (size_of_headers as usize).min(data_len);
        return ((rva as usize).checked_add(size)? <= end).then_some((rva as usize, end));
    }
    for s in sections {
        if s.raw_ptr != 0 && s.contains_rva(rva) {
            let delta = (rva - s.vaddr) as usize;
            if delta.checked_add(size)? > s.raw_size as usize {
                continue;
            }
            let off = (s.raw_ptr as usize).checked_add(delta)?;
            let end = (s.raw_ptr as usize)
                .checked_add(s.raw_size as usize)?
                .min(data_len);
            if off.checked_add(size)? <= end {
                return Some((off, end));
            }
        }
    }
    None
}

fn read_cstr(data: &[u8], off: usize, limit: usize) -> String {
    let hi = off.saturating_add(limit).min(data.len());
    section_name(&data[off..hi])
}

// ---------------------------------------------------------------------------
// Shannon entropy
// ---------------------------------------------------------------------------

/// Shannon entropy in bits per byte (0.0 to 8.0). Empty input yields 0.0.
pub fn shannon_entropy(data: &[u8]) -> f64 {
    shannon_entropy_cancellable(data, Cancellation::NEVER).expect("cancellation is disabled")
}

fn shannon_entropy_cancellable(data: &[u8], cancel: Cancellation<'_>) -> Result<f64, Cancelled> {
    if data.is_empty() {
        return Ok(0.0);
    }
    let mut counts = [0u64; 256];
    for chunk in data.chunks(64 * 1024) {
        cancel.check()?;
        for &byte in chunk {
            counts[byte as usize] += 1;
        }
    }
    Ok(entropy_from_counts(&counts, data.len()))
}

pub(crate) fn entropy_from_counts(counts: &[u64; 256], length: usize) -> f64 {
    let n = length as f64;
    let mut h = 0.0f64;
    for &c in counts.iter() {
        if c == 0 {
            continue;
        }
        let p = c as f64 / n;
        h -= p * p.log2();
    }
    h
}

// ---------------------------------------------------------------------------
// Little-endian read helpers (bounds-checked at call sites)
// ---------------------------------------------------------------------------

fn u16_le(data: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([data[off], data[off + 1]])
}
fn u32_le(data: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
}
fn u64_le(data: &[u8], off: usize) -> u64 {
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&data[off..off + 8]);
    u64::from_le_bytes(buf)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn immutable_import_proofs_require_one_loader_write_per_slot() {
        use crate::test_pe_builder::{Import, PeBuilder};

        let mut builder = PeBuilder::pe32_plus();
        builder.import("kernel32.dll", &[Import::named("GetLastError")]);
        builder.import("vcruntime140.dll", &[Import::named("memcpy")]);
        let built = builder.build();
        let slot = built.layout.imports[0].slots[0].slot_rva;
        assert!(unique_loader_slot(
            &built.bytes,
            &parse_bytes(&built.bytes),
            slot
        ));
        for destination in [slot, slot + 1] {
            let mut input = built.clone();
            let first_thunk = built.layout.imports[1].descriptor_rva + 16;
            input.patch(first_thunk, &destination.to_le_bytes());
            let pe = parse_bytes(&input.bytes);
            assert!(loader_owned_pointer_range(&input.bytes, &pe).is_some());
            assert!(!unique_loader_slot(&input.bytes, &pe, slot));
        }
    }

    #[test]
    fn entropy_scan_observes_cancellation_between_chunks() {
        let bytes = vec![42; 4 * 64 * 1024];
        let checks = std::cell::Cell::new(0);
        let cancelled = || {
            checks.set(checks.get() + 1);
            checks.get() == 3
        };
        assert!(shannon_entropy_cancellable(&bytes, Cancellation::new(&cancelled)).is_err());
        assert_eq!(checks.get(), 3);
    }

    #[test]
    fn empty_input_fails_closed() {
        let info = parse_bytes(&[]);
        assert!(!info.ok);
        assert!(info.error.as_deref().unwrap().contains("too short"));
    }

    #[test]
    fn non_mz_fails_closed() {
        let info = parse_bytes(&[0; 128]);
        assert!(!info.ok);
        assert!(info.error.as_deref().unwrap().contains("MZ"));
    }

    #[test]
    fn shannon_entropy_uniform_is_8() {
        let mut data = [0u8; 256];
        for (i, b) in data.iter_mut().enumerate() {
            *b = i as u8;
        }
        let h = shannon_entropy(&data);
        assert!(
            (h - 8.0).abs() < 1e-9,
            "uniform byte distribution -> ~8 bits, got {}",
            h
        );
    }

    #[test]
    fn shannon_entropy_constant_is_0() {
        let h = shannon_entropy(&[0xAA; 1024]);
        assert!(h.abs() < 1e-9);
    }

    #[test]
    fn section_flags_render() {
        let mut s = Section {
            name: ".text".into(),
            vaddr: 0x1000,
            vsize: 0x100,
            raw_ptr: 0x400,
            raw_size: 0x100,
            entropy: 0.0,
            readable: true,
            writable: false,
            executable: true,
        };
        assert_eq!(s.flags(), "R-X");
        s.writable = true;
        assert_eq!(s.flags(), "RWX");
    }

    #[test]
    fn section_contains_rva() {
        let s = Section {
            name: ".text".into(),
            vaddr: 0x1000,
            vsize: 0x200,
            raw_ptr: 0x400,
            raw_size: 0x200,
            entropy: 0.0,
            readable: true,
            writable: false,
            executable: true,
        };
        assert!(s.contains_rva(0x1000));
        assert!(s.contains_rva(0x11FF));
        assert!(!s.contains_rva(0x1200));
        assert!(!s.contains_rva(0x0FFF));
    }

    #[test]
    fn import_walk_has_global_thunk_and_descriptor_budgets() {
        let thunk_off = 0x150;
        let mut data = vec![1; thunk_off + (MAX_THUNKS as usize + 1) * 8];
        data[0x100..0x150].fill(0);
        // Two descriptors point at the same unterminated thunk array. The
        // budget must apply globally instead of 100,000 times per descriptor.
        for off in [0x100, 0x114] {
            data[off..off + 4].copy_from_slice(&0x1050u32.to_le_bytes());
            data[off + 12..off + 16].copy_from_slice(&0x103Cu32.to_le_bytes());
        }
        data[0x13C..0x145].copy_from_slice(b"test.dll\0");
        let sections = vec![Section {
            name: ".idata".into(),
            vaddr: 0x1000,
            vsize: data.len() as u32 - 0x100,
            raw_ptr: 0x100,
            raw_size: data.len() as u32 - 0x100,
            entropy: 0.0,
            readable: true,
            writable: false,
            executable: false,
        }];
        let (dlls, count) = parse_imports(&data, &sections, 0, 0x1000, 60, true);
        assert_eq!(dlls, ["test.dll", "test.dll"]);
        assert_eq!(count, MAX_THUNKS);

        // No valid thunk/name references, but no null descriptors either.
        let mut data = vec![0u8; 0x100 + (MAX_IMPORT_DLLS as usize + 1) * 20];
        let name_off = data.len();
        data.extend_from_slice(b"test.dll\0");
        let name_rva = 0x1000 + name_off as u32 - 0x100;
        for i in 0..=MAX_IMPORT_DLLS as usize {
            data[0x100 + i * 20 + 12..0x100 + i * 20 + 16].copy_from_slice(&name_rva.to_le_bytes());
        }
        let mut sections = sections;
        sections[0].raw_size = data.len() as u32 - 0x100;
        sections[0].vsize = sections[0].raw_size;
        let (dlls, count) = parse_imports(&data, &sections, 0, 0x1000, u32::MAX, true);
        assert_eq!(dlls.len(), MAX_IMPORT_DLLS as usize);
        assert_eq!(count, 0);
    }

    /// Hand-build a minimal PE32+ with 2 sections and confirm the section table
    /// walk + entry_section + flags round-trip.
    #[test]
    fn synthetic_pe32_plus_with_sections() {
        let mut buf = vec![0u8; 0x800];
        buf[0..2].copy_from_slice(b"MZ");
        buf[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        buf[0x80..0x84].copy_from_slice(b"PE\0\0");
        buf[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes()); // machine=x64
        buf[0x86..0x88].copy_from_slice(&2u16.to_le_bytes()); // n_sections=2
        buf[0x94..0x96].copy_from_slice(&240u16.to_le_bytes()); // opt_size
        buf[0x96..0x98].copy_from_slice(&0u16.to_le_bytes()); // characteristics
        buf[0x98..0x9A].copy_from_slice(&0x20Bu16.to_le_bytes()); // PE32+
        buf[0xA8..0xAC].copy_from_slice(&0x1000u32.to_le_bytes()); // entry_rva
        buf[0xB0..0xB8].copy_from_slice(&0x140000000u64.to_le_bytes()); // image_base
        buf[0x104..0x108].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes

        // Section table at opt(0x98) + 240 = 0x188
        let sect = 0x188usize;
        // Section 1: ".text", vaddr 0x1000, vsize 0x500, raw_size 0x200, raw_ptr 0x400
        buf[sect..sect + 5].copy_from_slice(b".text");
        buf[sect + 8..sect + 12].copy_from_slice(&0x500u32.to_le_bytes()); // vsize
        buf[sect + 12..sect + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // vaddr
        buf[sect + 16..sect + 20].copy_from_slice(&0x200u32.to_le_bytes()); // raw_size
        buf[sect + 20..sect + 24].copy_from_slice(&0x400u32.to_le_bytes()); // raw_ptr
        // characteristics: RX
        buf[sect + 36..sect + 40].copy_from_slice(&(SCN_MEM_READ | SCN_MEM_EXECUTE).to_le_bytes());
        // Section 2: ".data", vaddr 0x2000, vsize 0x300, raw_size 0x100, raw_ptr 0x600
        let sect2 = sect + 40;
        buf[sect2..sect2 + 5].copy_from_slice(b".data");
        buf[sect2 + 8..sect2 + 12].copy_from_slice(&0x300u32.to_le_bytes());
        buf[sect2 + 12..sect2 + 16].copy_from_slice(&0x2000u32.to_le_bytes());
        buf[sect2 + 16..sect2 + 20].copy_from_slice(&0x100u32.to_le_bytes());
        buf[sect2 + 20..sect2 + 24].copy_from_slice(&0x600u32.to_le_bytes());
        buf[sect2 + 36..sect2 + 40].copy_from_slice(&(SCN_MEM_READ | SCN_MEM_WRITE).to_le_bytes());

        let info = parse_bytes(&buf);
        assert!(info.ok, "parse failed: {:?}", info.error);
        assert_eq!(info.sections.len(), 2);
        assert_eq!(info.sections[0].name, ".text");
        assert_eq!(info.sections[0].vaddr, 0x1000);
        assert_eq!(info.sections[0].flags(), "R-X");
        assert_eq!(info.sections[1].name, ".data");
        assert_eq!(info.sections[1].flags(), "RW-");
        assert_eq!(info.entry_section.as_deref(), Some(".text"));
    }
}
