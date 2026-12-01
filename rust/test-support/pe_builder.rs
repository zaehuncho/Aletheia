//! Minimal PE32 and PE32+ writer for tests (suite plan T01-P0, shared test
//! support per master plan C30).
//!
//! [`PeBuilder`] places headers, sections with chosen raw and virtual sizes and
//! characteristics, an entry point, import descriptors with separate lookup
//! (INT) and address (IAT) tables, an export directory, one `RT_RCDATA`
//! resource, overlay bytes, a certificate table, and any other data directory
//! the caller points into a section (for example `.pdata`). [`Layout`] reports
//! where each piece landed so tests can assert exact spans.
//!
//! The layout is deterministic. Caller sections come first, in insertion
//! order, at [`SECTION_ALIGNMENT`] boundaries from RVA `0x1000`; `.idata`,
//! `.edata`, and `.rsrc` follow when imports, exports, or the resource are
//! used. Raw data is padded to [`FILE_ALIGNMENT`] and packed after the headers,
//! the overlay follows the last raw section, and the certificate table ends
//! the file at an 8-byte-aligned offset. A section without data gets no raw
//! bytes (`SizeOfRawData` 0, like UPX0). The writer emits no relocations,
//! DOS stub program, Rich header, debug directory, timestamp, or checksum.
//!
//! The builder uses only `std`, so any test crate can include it. The
//! `aletheia-core` unit tests reach it as `crate::test_pe_builder`. An
//! integration test includes it with
//! `#[path = "../../test-support/pe_builder.rs"] mod pe_builder;` and also
//! needs `use aletheia_core::{analysis, cancellation, pe};` at its crate root,
//! because the self-tests at the end of this file check the builder against
//! the real parsers through those paths.
//!
//! Misuse, such as a section name longer than 8 bytes or an offset outside its
//! section, panics: it is a bug in the calling test, not hostile input. Make
//! malformed variants by editing [`BuiltPe::bytes`] after building.

// Each including test crate uses a different subset of this file.
#![allow(dead_code)]

use std::ops::Range;

pub const FILE_ALIGNMENT: u32 = 0x200;
pub const SECTION_ALIGNMENT: u32 = 0x1000;
/// File offset of the `PE\0\0` signature (`e_lfanew`).
pub const PE_HEADER: usize = 0x80;
/// File offset of the optional header.
pub const OPTIONAL_HEADER: usize = PE_HEADER + 24;
pub const DIRECTORY_COUNT: usize = 16;
const MAX_SECTIONS: usize = 96;
const MAX_SECTION_BYTES: usize = 256 * 1024 * 1024;

// `IMAGE_SCN_*` section characteristics.
pub const SCN_CNT_CODE: u32 = 0x0000_0020;
pub const SCN_CNT_INITIALIZED_DATA: u32 = 0x0000_0040;
pub const SCN_CNT_UNINITIALIZED_DATA: u32 = 0x0000_0080;
pub const SCN_MEM_EXECUTE: u32 = 0x2000_0000;
pub const SCN_MEM_READ: u32 = 0x4000_0000;
pub const SCN_MEM_WRITE: u32 = 0x8000_0000;
/// `.text`: code, readable, executable.
pub const CODE: u32 = SCN_CNT_CODE | SCN_MEM_EXECUTE | SCN_MEM_READ;
/// `.rdata`: initialized, read-only.
pub const RDATA: u32 = SCN_CNT_INITIALIZED_DATA | SCN_MEM_READ;
/// `.data`: initialized, readable, writable.
pub const DATA: u32 = SCN_CNT_INITIALIZED_DATA | SCN_MEM_READ | SCN_MEM_WRITE;

// Data directory indexes.
pub const DIR_EXPORT: usize = 0;
pub const DIR_IMPORT: usize = 1;
pub const DIR_RESOURCE: usize = 2;
pub const DIR_EXCEPTION: usize = 3;
/// The only directory whose address is a file offset.
pub const DIR_SECURITY: usize = 4;
pub const DIR_BASE_RELOCATION: usize = 5;
pub const DIR_DEBUG: usize = 6;
pub const DIR_TLS: usize = 9;
pub const DIR_LOAD_CONFIG: usize = 10;
pub const DIR_IAT: usize = 12;
pub const DIR_CLR: usize = 14;

pub const RT_RCDATA: u32 = 10;
/// Language of the RCDATA leaf (en-US).
pub const RCDATA_LANGUAGE: u32 = 0x0409;
pub const WIN_CERT_REVISION_2_0: u16 = 0x0200;
pub const WIN_CERT_TYPE_X509: u16 = 0x0001;
pub const WIN_CERT_TYPE_PKCS_SIGNED_DATA: u16 = 0x0002;

const IMPORT_DESCRIPTOR_BYTES: usize = 20;
const EXPORT_DIRECTORY_BYTES: usize = 40;
const RESOURCE_PAYLOAD: usize = 0x58;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Pe32,
    Pe32Plus,
}

impl Format {
    pub fn pointer_size(self) -> usize {
        match self {
            Self::Pe32 => 4,
            Self::Pe32Plus => 8,
        }
    }

    pub fn optional_header_size(self) -> usize {
        match self {
            Self::Pe32 => 224,
            Self::Pe32Plus => 240,
        }
    }

    /// Offset of data directory 0 inside the optional header.
    pub fn directories_offset(self) -> usize {
        match self {
            Self::Pe32 => 96,
            Self::Pe32Plus => 112,
        }
    }

    pub fn ordinal_flag(self) -> u64 {
        match self {
            Self::Pe32 => 1 << 31,
            Self::Pe32Plus => 1 << 63,
        }
    }

    fn magic(self) -> u16 {
        match self {
            Self::Pe32 => 0x10b,
            Self::Pe32Plus => 0x20b,
        }
    }
}

/// A caller section, by insertion order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SectionId(pub usize);

/// One imported symbol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Import {
    Name { hint: u16, name: String },
    Ordinal(u16),
}

impl Import {
    pub fn named(name: &str) -> Self {
        Self::Name {
            hint: 0,
            name: name.into(),
        }
    }
}

/// Where a structure landed. `rva` is `None` for file-only data (overlay,
/// certificate table); `size` is the declared size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Placed {
    pub rva: Option<u32>,
    pub file_offset: usize,
    pub size: usize,
}

impl Placed {
    pub fn file_range(&self) -> Range<usize> {
        self.file_offset..self.file_offset + self.size
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlacedSection {
    pub name: String,
    pub rva: u32,
    pub virtual_size: u32,
    /// 0 when the section has no raw data.
    pub raw_ptr: u32,
    pub raw_size: u32,
    pub characteristics: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlacedImport {
    pub library: String,
    pub descriptor_rva: u32,
    pub name_rva: u32,
    /// `OriginalFirstThunk`: the INT.
    pub lookup_rva: u32,
    /// `FirstThunk`: the IAT.
    pub iat_rva: u32,
    pub slots: Vec<PlacedSlot>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlacedSlot {
    pub symbol: Import,
    pub lookup_rva: u32,
    pub slot_rva: u32,
    /// The `IMAGE_IMPORT_BY_NAME` entry, for named imports.
    pub hint_name_rva: Option<u32>,
    /// The value written to both the INT and the IAT entry.
    pub value: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlacedExport {
    pub name: String,
    /// Biased ordinal (`Base` is 1).
    pub ordinal: u32,
    pub target_rva: u32,
    pub address_entry_rva: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    pub format: Format,
    pub machine: u16,
    pub image_base: u64,
    pub entry_rva: u32,
    pub size_of_headers: u32,
    pub size_of_image: u32,
    /// File offset of data directory 0.
    pub data_directories: usize,
    pub section_table: usize,
    /// Zero-filled header bytes after the section table.
    pub header_slack: Range<usize>,
    /// In section-table order, synthesized sections included.
    pub sections: Vec<PlacedSection>,
    /// Each nonzero data directory as written.
    pub directories: [Option<Placed>; DIRECTORY_COUNT],
    pub imports: Vec<PlacedImport>,
    /// In address-table order.
    pub exports: Vec<PlacedExport>,
    /// The RCDATA payload.
    pub rcdata: Option<Placed>,
    /// End of the last raw section, where the overlay begins.
    pub image_end: usize,
    /// The caller's overlay bytes. Alignment padding before the certificate
    /// table and the table itself also lie past `image_end`.
    pub overlay: Option<Placed>,
    /// The whole certificate table, as directory 4 declares it.
    pub certificate: Option<Placed>,
}

#[derive(Debug, Clone)]
pub struct BuiltPe {
    pub bytes: Vec<u8>,
    pub layout: Layout,
}

impl BuiltPe {
    /// File offset backing `size` bytes at `rva`, from headers or one section's
    /// raw data. Virtual zero-fill has no backing.
    pub fn file_offset(&self, rva: u32, size: usize) -> Option<usize> {
        file_offset(
            &self.layout.sections,
            self.layout.size_of_headers,
            rva,
            size,
        )
    }

    /// Overwrite file bytes at an RVA, such as resolved pointers in the IAT.
    pub fn patch(&mut self, rva: u32, data: &[u8]) {
        let offset = self
            .file_offset(rva, data.len())
            .unwrap_or_else(|| panic!("RVA {rva:#x} + {:#x} has no file backing", data.len()));
        self.bytes[offset..offset + data.len()].copy_from_slice(data);
    }

    /// The image as a loader would map it: `SizeOfImage` bytes holding the
    /// headers and each section's raw data at its RVA, zero elsewhere.
    pub fn mapped(&self) -> Vec<u8> {
        let layout = &self.layout;
        let mut image = vec![0; layout.size_of_image as usize];
        let headers = layout.size_of_headers as usize;
        image[..headers].copy_from_slice(&self.bytes[..headers]);
        for section in &layout.sections {
            let (rva, raw, size) = (
                section.rva as usize,
                section.raw_ptr as usize,
                section.raw_size as usize,
            );
            image[rva..rva + size].copy_from_slice(&self.bytes[raw..raw + size]);
        }
        image
    }
}

#[derive(Debug, Clone)]
struct SectionSpec {
    name: String,
    data: Vec<u8>,
    virtual_size: u32,
    characteristics: u32,
}

impl SectionSpec {
    fn raw_size(&self) -> u32 {
        (self.data.len() as u32).next_multiple_of(FILE_ALIGNMENT)
    }

    /// RVA of the following section.
    fn next_rva(&self, rva: u32) -> u32 {
        let extent = self.virtual_size.max(self.raw_size()).max(1);
        rva.checked_add(extent)
            .and_then(|end| end.checked_next_multiple_of(SECTION_ALIGNMENT))
            .expect("image exceeds the 32-bit RVA space")
    }
}

#[derive(Debug, Clone)]
struct ExportSpec {
    name: String,
    section: SectionId,
    offset: u32,
}

#[derive(Debug, Clone)]
struct DirectorySpec {
    index: usize,
    section: SectionId,
    offset: u32,
    size: u32,
}

#[derive(Debug, Clone)]
pub struct PeBuilder {
    format: Format,
    machine: u16,
    image_base: u64,
    dll: bool,
    reserved_headers: u32,
    entry: Option<(SectionId, u32)>,
    sections: Vec<SectionSpec>,
    imports: Vec<(String, Vec<Import>)>,
    library: String,
    exports: Vec<ExportSpec>,
    rcdata: Option<(u32, Vec<u8>)>,
    overlay: Vec<u8>,
    certificate: Option<(u16, Vec<u8>)>,
    directories: Vec<DirectorySpec>,
}

impl PeBuilder {
    /// An executable for x86 (PE32, base `0x400000`) or x64 (PE32+, base
    /// `0x140000000`) with no sections yet and entry RVA 0.
    pub fn new(format: Format) -> Self {
        let (machine, image_base) = match format {
            Format::Pe32 => (0x14c, 0x40_0000),
            Format::Pe32Plus => (0x8664, 0x1_4000_0000),
        };
        Self {
            format,
            machine,
            image_base,
            dll: false,
            reserved_headers: 0,
            entry: None,
            sections: Vec::new(),
            imports: Vec::new(),
            library: "builder.dll".into(),
            exports: Vec::new(),
            rcdata: None,
            overlay: Vec::new(),
            certificate: None,
            directories: Vec::new(),
        }
    }

    pub fn pe32() -> Self {
        Self::new(Format::Pe32)
    }

    pub fn pe32_plus() -> Self {
        Self::new(Format::Pe32Plus)
    }

    pub fn machine(&mut self, machine: u16) -> &mut Self {
        self.machine = machine;
        self
    }

    pub fn image_base(&mut self, image_base: u64) -> &mut Self {
        assert!(
            self.format == Format::Pe32Plus || image_base <= u64::from(u32::MAX),
            "a PE32 image base must fit in 32 bits"
        );
        self.image_base = image_base;
        self
    }

    /// Set `IMAGE_FILE_DLL`.
    pub fn dll(&mut self) -> &mut Self {
        self.dll = true;
        self
    }

    /// Reserve at least `size` header bytes, rounded up to [`FILE_ALIGNMENT`],
    /// for example to leave room for a UPX `PackHeader` at file offset `0x3e0`.
    /// Call it before reading section RVAs: a reservation above `0x1000` moves
    /// the first section.
    pub fn reserve_headers(&mut self, size: u32) -> &mut Self {
        self.reserved_headers = size;
        self
    }

    /// A section whose virtual size equals its data length.
    pub fn section(&mut self, name: &str, data: &[u8], characteristics: u32) -> SectionId {
        let virtual_size = u32::try_from(data.len()).expect("section data fits in 32 bits");
        self.section_with_virtual_size(name, data, virtual_size, characteristics)
    }

    /// A section with an explicit virtual size. Empty `data` gives a section
    /// with no raw bytes; a virtual size above the data length adds zero-fill.
    pub fn section_with_virtual_size(
        &mut self,
        name: &str,
        data: &[u8],
        virtual_size: u32,
        characteristics: u32,
    ) -> SectionId {
        assert!(name.len() <= 8, "section name {name:?} exceeds 8 bytes");
        assert!(
            data.len() <= MAX_SECTION_BYTES,
            "section data exceeds 256 MiB"
        );
        self.sections.push(SectionSpec {
            name: name.into(),
            data: data.to_vec(),
            virtual_size,
            characteristics,
        });
        SectionId(self.sections.len() - 1)
    }

    /// RVA of a caller section. Synthesized sections follow every caller
    /// section, so this does not change as imports, exports, or the resource
    /// are added.
    pub fn section_rva(&self, section: SectionId) -> u32 {
        assert!(section.0 < self.sections.len(), "unknown {section:?}");
        self.sections[..section.0]
            .iter()
            .fold(self.first_rva(), |rva, spec| spec.next_rva(rva))
    }

    pub fn entry(&mut self, section: SectionId, offset: u32) -> &mut Self {
        self.check_offset(section, offset);
        self.entry = Some((section, offset));
        self
    }

    /// One import descriptor. Its INT and IAT entries both hold the hint/name
    /// RVA or the ordinal, as in an unbound image.
    pub fn import(&mut self, library: &str, symbols: &[Import]) -> &mut Self {
        assert!(
            !library.is_empty() && !library.contains('\0'),
            "invalid library name {library:?}"
        );
        for symbol in symbols {
            if let Import::Name { name, .. } = symbol {
                assert!(
                    !name.is_empty() && !name.contains('\0'),
                    "invalid import name {name:?}"
                );
            }
        }
        self.imports.push((library.into(), symbols.to_vec()));
        self
    }

    /// The export directory's `Name` (default `builder.dll`).
    pub fn library_name(&mut self, name: &str) -> &mut Self {
        assert!(!name.contains('\0'), "invalid library name {name:?}");
        self.library = name.into();
        self
    }

    /// A named export. Ordinals follow insertion order from 1; the name table
    /// is sorted, as the loader's binary search requires.
    pub fn export(&mut self, name: &str, section: SectionId, offset: u32) -> &mut Self {
        assert!(
            !name.is_empty() && !name.contains('\0'),
            "invalid export name {name:?}"
        );
        assert!(
            self.exports.iter().all(|export| export.name != name),
            "duplicate export {name:?}"
        );
        self.check_offset(section, offset);
        self.exports.push(ExportSpec {
            name: name.into(),
            section,
            offset,
        });
        self
    }

    /// The single resource: `RT_RCDATA` / `id` / [`RCDATA_LANGUAGE`].
    pub fn rcdata(&mut self, id: u32, data: &[u8]) -> &mut Self {
        assert!(
            self.rcdata.is_none(),
            "the builder writes one RCDATA resource"
        );
        assert!(id < 1 << 31, "resource IDs have the high bit clear");
        self.rcdata = Some((id, data.to_vec()));
        self
    }

    /// Bytes appended after the last raw section.
    pub fn overlay(&mut self, data: &[u8]) -> &mut Self {
        self.overlay = data.to_vec();
        self
    }

    /// A certificate table with one revision 2.0 `WIN_CERTIFICATE`. Use
    /// [`WIN_CERT_TYPE_X509`] to keep the Authenticode reader from decoding
    /// `body` as PKCS#7.
    pub fn certificate(&mut self, certificate_type: u16, body: &[u8]) -> &mut Self {
        self.certificate = Some((certificate_type, body.to_vec()));
        self
    }

    /// Point data directory `index` at raw bytes of a caller section, such as
    /// `.pdata` for [`DIR_EXCEPTION`]. The builder's own directories (export,
    /// import, resource, security, IAT) cannot be redirected here.
    pub fn directory(
        &mut self,
        index: usize,
        section: SectionId,
        offset: u32,
        size: u32,
    ) -> &mut Self {
        assert!(index < DIRECTORY_COUNT, "directory index {index} >= 16");
        assert!(
            ![DIR_EXPORT, DIR_IMPORT, DIR_RESOURCE, DIR_SECURITY, DIR_IAT].contains(&index),
            "directory {index} is written by the builder"
        );
        assert!(
            self.directories.iter().all(|entry| entry.index != index),
            "directory {index} is already placed"
        );
        let end = offset as usize + size as usize;
        assert!(
            end <= self.sections[section.0].data.len(),
            "directory {index} must lie in the section's raw data"
        );
        self.directories.push(DirectorySpec {
            index,
            section,
            offset,
            size,
        });
        self
    }

    pub fn build(&self) -> BuiltPe {
        let format = self.format;
        let mut planned = Planned {
            specs: Vec::with_capacity(self.sections.len() + 3),
            rvas: Vec::with_capacity(self.sections.len() + 3),
            next_rva: self.first_rva(),
        };
        for spec in &self.sections {
            planned.push(spec.clone());
        }
        let user_rvas = planned.rvas.clone();
        let user_rva = |section: SectionId, offset: u32| user_rvas[section.0] + offset;
        let entry_rva = self
            .entry
            .map_or(0, |(section, offset)| user_rva(section, offset));
        let export_targets: Vec<u32> = self
            .exports
            .iter()
            .map(|export| user_rva(export.section, export.offset))
            .collect();
        // RVA-based directories, resolved to file offsets after layout.
        let mut rva_directories: Vec<(usize, u32, usize)> = self
            .directories
            .iter()
            .map(|entry| {
                let rva = user_rva(entry.section, entry.offset);
                (entry.index, rva, entry.size as usize)
            })
            .collect();

        let mut imports = Vec::new();
        if !self.imports.is_empty() {
            let rva = planned.next_rva;
            let table = import_section(format, &self.imports, rva);
            rva_directories.push((DIR_IMPORT, rva, table.descriptors));
            rva_directories.push((DIR_IAT, rva + table.iat.start as u32, table.iat.len()));
            imports = table.imports;
            planned.synthesize(".idata", table.data, DATA);
        }
        let mut exports = Vec::new();
        if !self.exports.is_empty() {
            let rva = planned.next_rva;
            let names: Vec<&str> = self.exports.iter().map(|e| e.name.as_str()).collect();
            let data = export_section(&self.library, &names, &export_targets, rva);
            rva_directories.push((DIR_EXPORT, rva, data.len()));
            exports = names
                .iter()
                .zip(&export_targets)
                .enumerate()
                .map(|(index, (name, &target_rva))| PlacedExport {
                    name: (*name).into(),
                    ordinal: index as u32 + 1,
                    target_rva,
                    address_entry_rva: rva + (EXPORT_DIRECTORY_BYTES + index * 4) as u32,
                })
                .collect();
            planned.synthesize(".edata", data, RDATA);
        }
        let mut rcdata_rva = None;
        if let Some((id, payload)) = &self.rcdata {
            let rva = planned.next_rva;
            let data = resource_section(*id, payload, rva);
            rva_directories.push((DIR_RESOURCE, rva, data.len()));
            rcdata_rva = Some((rva + RESOURCE_PAYLOAD as u32, payload.len()));
            planned.synthesize(".rsrc", data, RDATA);
        }
        let Planned {
            specs: sections,
            rvas,
            next_rva,
        } = planned;
        assert!(
            sections.len() <= MAX_SECTIONS,
            "{} sections exceed the parser's limit of {MAX_SECTIONS}",
            sections.len()
        );

        let section_table = OPTIONAL_HEADER + format.optional_header_size();
        let table_end = section_table + 40 * sections.len();
        let size_of_headers = table_end
            .max(self.reserved_headers as usize)
            .next_multiple_of(FILE_ALIGNMENT as usize);
        assert!(
            size_of_headers <= self.first_rva() as usize,
            "headers ({size_of_headers:#x} bytes) overlap the first section; reserve more headers"
        );
        let mut file_end = size_of_headers;
        let placed: Vec<PlacedSection> = sections
            .iter()
            .zip(&rvas)
            .map(|(spec, &rva)| {
                let raw_size = spec.raw_size();
                let raw_ptr = if raw_size == 0 { 0 } else { file_end as u32 };
                file_end += raw_size as usize;
                PlacedSection {
                    name: spec.name.clone(),
                    rva,
                    virtual_size: spec.virtual_size,
                    raw_ptr,
                    raw_size,
                    characteristics: spec.characteristics,
                }
            })
            .collect();
        let image_end = file_end;
        let overlay = (!self.overlay.is_empty()).then_some(Placed {
            rva: None,
            file_offset: image_end,
            size: self.overlay.len(),
        });
        file_end += self.overlay.len();
        let certificate = self.certificate.as_ref().map(|(_, body)| {
            let placed = Placed {
                rva: None,
                file_offset: file_end.next_multiple_of(8),
                size: (8 + body.len()).next_multiple_of(8),
            };
            file_end = placed.file_offset + placed.size;
            placed
        });

        let headers = size_of_headers as u32;
        let backed = |rva: u32, size: usize| Placed {
            rva: Some(rva),
            file_offset: file_offset(&placed, headers, rva, size)
                .expect("builder structures have file backing"),
            size,
        };
        let mut directories = [None; DIRECTORY_COUNT];
        for &(index, rva, size) in &rva_directories {
            directories[index] = Some(backed(rva, size));
        }
        directories[DIR_SECURITY] = certificate;
        let layout = Layout {
            format,
            machine: self.machine,
            image_base: self.image_base,
            entry_rva,
            size_of_headers: headers,
            size_of_image: next_rva,
            data_directories: OPTIONAL_HEADER + format.directories_offset(),
            section_table,
            header_slack: table_end..size_of_headers,
            directories,
            imports,
            exports,
            rcdata: rcdata_rva.map(|(rva, size)| backed(rva, size)),
            image_end,
            overlay,
            certificate,
            sections: placed,
        };
        let bytes = self.write(&layout, &sections, file_end);
        BuiltPe { bytes, layout }
    }

    fn first_rva(&self) -> u32 {
        self.reserved_headers
            .max(1)
            .next_multiple_of(SECTION_ALIGNMENT)
    }

    fn check_offset(&self, section: SectionId, offset: u32) {
        let spec = self
            .sections
            .get(section.0)
            .unwrap_or_else(|| panic!("unknown {section:?}"));
        assert!(
            offset < spec.virtual_size.max(spec.raw_size()).max(1),
            "offset {offset:#x} lies outside section {:?}",
            spec.name
        );
    }

    fn write(&self, layout: &Layout, sections: &[SectionSpec], file_len: usize) -> Vec<u8> {
        let format = layout.format;
        let mut bytes = vec![0; file_len];
        put(&mut bytes, 0, b"MZ");
        put_u32(&mut bytes, 0x3c, PE_HEADER as u32);
        put(&mut bytes, PE_HEADER, b"PE\0\0");

        let coff = PE_HEADER + 4;
        let width_flag = match format {
            Format::Pe32 => 0x0100,     // IMAGE_FILE_32BIT_MACHINE
            Format::Pe32Plus => 0x0020, // IMAGE_FILE_LARGE_ADDRESS_AWARE
        };
        let dll_flag = if self.dll { 0x2000 } else { 0 };
        put_u16(&mut bytes, coff, layout.machine);
        put_u16(&mut bytes, coff + 2, sections.len() as u16);
        put_u16(&mut bytes, coff + 16, format.optional_header_size() as u16);
        put_u16(&mut bytes, coff + 18, 0x0002 | width_flag | dll_flag);

        let sum = |flag: u32| -> u32 {
            layout
                .sections
                .iter()
                .filter(|section| section.characteristics & flag != 0)
                .map(|section| match flag {
                    SCN_CNT_UNINITIALIZED_DATA => section.virtual_size,
                    _ => section.raw_size,
                })
                .sum()
        };
        let first = |code: bool| {
            layout
                .sections
                .iter()
                .find(|section| (section.characteristics & SCN_CNT_CODE != 0) == code)
                .map_or(0, |section| section.rva)
        };
        let o = OPTIONAL_HEADER;
        put_u16(&mut bytes, o, format.magic());
        bytes[o + 2] = 14; // MajorLinkerVersion
        put_u32(&mut bytes, o + 4, sum(SCN_CNT_CODE));
        put_u32(&mut bytes, o + 8, sum(SCN_CNT_INITIALIZED_DATA));
        put_u32(&mut bytes, o + 12, sum(SCN_CNT_UNINITIALIZED_DATA));
        put_u32(&mut bytes, o + 16, layout.entry_rva);
        put_u32(&mut bytes, o + 20, first(true));
        match format {
            Format::Pe32 => {
                put_u32(&mut bytes, o + 24, first(false));
                put_u32(&mut bytes, o + 28, layout.image_base as u32);
            }
            Format::Pe32Plus => put_u64(&mut bytes, o + 24, layout.image_base),
        }
        put_u32(&mut bytes, o + 32, SECTION_ALIGNMENT);
        put_u32(&mut bytes, o + 36, FILE_ALIGNMENT);
        put_u16(&mut bytes, o + 40, 6); // MajorOperatingSystemVersion
        put_u16(&mut bytes, o + 48, 6); // MajorSubsystemVersion
        put_u32(&mut bytes, o + 56, layout.size_of_image);
        put_u32(&mut bytes, o + 60, layout.size_of_headers);
        put_u16(&mut bytes, o + 68, 3); // IMAGE_SUBSYSTEM_WINDOWS_CUI
        put_u16(&mut bytes, o + 70, 0x0100); // IMAGE_DLLCHARACTERISTICS_NX_COMPAT
        let width = format.pointer_size();
        for (index, value) in [0x10_0000, 0x1000, 0x10_0000, 0x1000]
            .into_iter()
            .enumerate()
        {
            put_pointer(&mut bytes, o + 72 + index * width, value, width);
        }
        put_u32(
            &mut bytes,
            layout.data_directories - 4,
            DIRECTORY_COUNT as u32,
        );
        for (index, entry) in layout.directories.iter().enumerate() {
            if let Some(entry) = entry {
                let address = entry.rva.unwrap_or(entry.file_offset as u32);
                let at = layout.data_directories + index * 8;
                put_u32(&mut bytes, at, address);
                put_u32(&mut bytes, at + 4, entry.size as u32);
            }
        }

        for (index, (section, spec)) in layout.sections.iter().zip(sections).enumerate() {
            let header = layout.section_table + index * 40;
            put(&mut bytes, header, spec.name.as_bytes());
            put_u32(&mut bytes, header + 8, section.virtual_size);
            put_u32(&mut bytes, header + 12, section.rva);
            put_u32(&mut bytes, header + 16, section.raw_size);
            put_u32(&mut bytes, header + 20, section.raw_ptr);
            put_u32(&mut bytes, header + 36, section.characteristics);
            put(&mut bytes, section.raw_ptr as usize, &spec.data);
        }
        if let Some(overlay) = layout.overlay {
            put(&mut bytes, overlay.file_offset, &self.overlay);
        }
        if let (Some(table), Some((certificate_type, body))) =
            (layout.certificate, &self.certificate)
        {
            put_u32(&mut bytes, table.file_offset, (8 + body.len()) as u32);
            put_u16(&mut bytes, table.file_offset + 4, WIN_CERT_REVISION_2_0);
            put_u16(&mut bytes, table.file_offset + 6, *certificate_type);
            put(&mut bytes, table.file_offset + 8, body);
        }
        bytes
    }
}

/// Sections with their RVAs, in table order.
struct Planned {
    specs: Vec<SectionSpec>,
    rvas: Vec<u32>,
    next_rva: u32,
}

impl Planned {
    fn push(&mut self, spec: SectionSpec) {
        self.rvas.push(self.next_rva);
        self.next_rva = spec.next_rva(self.next_rva);
        self.specs.push(spec);
    }

    fn synthesize(&mut self, name: &str, data: Vec<u8>, characteristics: u32) {
        self.push(SectionSpec {
            name: name.into(),
            virtual_size: data.len() as u32,
            data,
            characteristics,
        });
    }
}

fn file_offset(
    sections: &[PlacedSection],
    size_of_headers: u32,
    rva: u32,
    size: usize,
) -> Option<usize> {
    let end = u64::from(rva) + size as u64;
    if end <= u64::from(size_of_headers) {
        return Some(rva as usize);
    }
    sections
        .iter()
        .find(|section| {
            section.raw_size != 0
                && rva >= section.rva
                && end <= u64::from(section.rva) + u64::from(section.raw_size)
        })
        .map(|section| (section.raw_ptr + (rva - section.rva)) as usize)
}

struct ImportSection {
    data: Vec<u8>,
    /// Descriptor bytes, terminator included.
    descriptors: usize,
    /// Section-relative range of every IAT, contiguous.
    iat: Range<usize>,
    imports: Vec<PlacedImport>,
}

/// Descriptors and their terminator, then every INT, then every IAT, then
/// hint/name entries, then library names.
fn import_section(format: Format, modules: &[(String, Vec<Import>)], base: u32) -> ImportSection {
    let width = format.pointer_size();
    let descriptors = (modules.len() + 1) * IMPORT_DESCRIPTOR_BYTES;
    let lookup_start = descriptors.next_multiple_of(8);
    let entries: usize = modules.iter().map(|(_, symbols)| symbols.len() + 1).sum();
    let iat_start = lookup_start + entries * width;
    let iat_end = iat_start + entries * width;
    let mut data = vec![0; iat_end];
    let mut hint_names = Vec::new();
    for symbol in modules.iter().flat_map(|(_, symbols)| symbols) {
        hint_names.push(match symbol {
            Import::Name { hint, name } => {
                data.resize(data.len().next_multiple_of(2), 0);
                let offset = data.len();
                data.extend_from_slice(&hint.to_le_bytes());
                data.extend_from_slice(name.as_bytes());
                data.push(0);
                Some(offset)
            }
            Import::Ordinal(_) => None,
        });
    }
    let mut hint_names = hint_names.into_iter();
    let rva = |offset: usize| base + offset as u32;
    let (mut lookup, mut iat) = (lookup_start, iat_start);
    let mut imports = Vec::with_capacity(modules.len());
    for (index, (library, symbols)) in modules.iter().enumerate() {
        let name = data.len();
        data.extend_from_slice(library.as_bytes());
        data.push(0);
        let descriptor = index * IMPORT_DESCRIPTOR_BYTES;
        put_u32(&mut data, descriptor, rva(lookup)); // OriginalFirstThunk
        put_u32(&mut data, descriptor + 12, rva(name));
        put_u32(&mut data, descriptor + 16, rva(iat)); // FirstThunk
        let mut placed = PlacedImport {
            library: library.clone(),
            descriptor_rva: rva(descriptor),
            name_rva: rva(name),
            lookup_rva: rva(lookup),
            iat_rva: rva(iat),
            slots: Vec::with_capacity(symbols.len()),
        };
        for symbol in symbols {
            let hint_name_rva = hint_names.next().expect("one entry per symbol").map(rva);
            let value = match symbol {
                Import::Name { .. } => u64::from(hint_name_rva.expect("named import")),
                Import::Ordinal(ordinal) => format.ordinal_flag() | u64::from(*ordinal),
            };
            put_pointer(&mut data, lookup, value, width);
            put_pointer(&mut data, iat, value, width);
            placed.slots.push(PlacedSlot {
                symbol: symbol.clone(),
                lookup_rva: rva(lookup),
                slot_rva: rva(iat),
                hint_name_rva,
                value,
            });
            lookup += width;
            iat += width;
        }
        // The zero terminators of this INT and IAT.
        lookup += width;
        iat += width;
        imports.push(placed);
    }
    ImportSection {
        data,
        descriptors,
        iat: iat_start..iat_end,
        imports,
    }
}

/// Directory, address table, sorted name pointers, ordinals, library name,
/// then export names in sorted order.
fn export_section(library: &str, names: &[&str], targets: &[u32], base: u32) -> Vec<u8> {
    let count = names.len();
    assert!(count <= usize::from(u16::MAX), "too many exports");
    let addresses = EXPORT_DIRECTORY_BYTES;
    let name_pointers = addresses + 4 * count;
    let ordinals = name_pointers + 4 * count;
    let mut data = vec![0; ordinals + 2 * count];
    let rva = |offset: usize| base + offset as u32;
    let library_name = data.len();
    data.extend_from_slice(library.as_bytes());
    data.push(0);
    let mut sorted: Vec<usize> = (0..count).collect();
    sorted.sort_by_key(|&index| names[index].as_bytes());
    for (position, &index) in sorted.iter().enumerate() {
        let name = data.len();
        data.extend_from_slice(names[index].as_bytes());
        data.push(0);
        put_u32(&mut data, name_pointers + 4 * position, rva(name));
        put_u16(&mut data, ordinals + 2 * position, index as u16);
    }
    for (index, &target) in targets.iter().enumerate() {
        put_u32(&mut data, addresses + 4 * index, target);
    }
    put_u32(&mut data, 12, rva(library_name));
    put_u32(&mut data, 16, 1); // Base
    put_u32(&mut data, 20, count as u32);
    put_u32(&mut data, 24, count as u32);
    put_u32(&mut data, 28, rva(addresses));
    put_u32(&mut data, 32, rva(name_pointers));
    put_u32(&mut data, 36, rva(ordinals));
    data
}

/// Root (type) at 0x00, name level at 0x18, language level at 0x30, data
/// entry at 0x48, payload at [`RESOURCE_PAYLOAD`]. Each level has one ID entry.
fn resource_section(id: u32, payload: &[u8], base: u32) -> Vec<u8> {
    const SUBDIRECTORY: u32 = 1 << 31;
    let mut data = vec![0; RESOURCE_PAYLOAD];
    for (table, key, next) in [
        (0x00, RT_RCDATA, SUBDIRECTORY | 0x18),
        (0x18, id, SUBDIRECTORY | 0x30),
        (0x30, RCDATA_LANGUAGE, 0x48),
    ] {
        put_u16(&mut data, table + 14, 1); // NumberOfIdEntries
        put_u32(&mut data, table + 16, key);
        put_u32(&mut data, table + 20, next);
    }
    put_u32(&mut data, 0x48, base + RESOURCE_PAYLOAD as u32);
    put_u32(&mut data, 0x4c, payload.len() as u32);
    data.extend_from_slice(payload);
    data
}

fn put(bytes: &mut [u8], offset: usize, value: &[u8]) {
    bytes[offset..offset + value.len()].copy_from_slice(value);
}

fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
    put(bytes, offset, &value.to_le_bytes());
}

fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    put(bytes, offset, &value.to_le_bytes());
}

fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
    put(bytes, offset, &value.to_le_bytes());
}

fn put_pointer(bytes: &mut [u8], offset: usize, value: u64, width: usize) {
    put(bytes, offset, &value.to_le_bytes()[..width]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::AnalysisSnapshot;
    use crate::cancellation::Cancellation;
    use crate::pe::{
        self, X64FunctionRange,
        metadata::{ExportKind, ImportSymbol, Report, ResourceKey, Span},
    };

    const FORMATS: [Format; 2] = [Format::Pe32, Format::Pe32Plus];

    fn span(placed: Placed) -> Span {
        Span {
            rva: placed.rva,
            file_offset: placed.file_offset,
            size: placed.size,
        }
    }

    fn read_pointer(bytes: &[u8], offset: usize, width: usize) -> u64 {
        let mut value = [0; 8];
        value[..width].copy_from_slice(&bytes[offset..offset + width]);
        u64::from_le_bytes(value)
    }

    /// `pe::parse_bytes` accepts the file and agrees with the layout.
    fn parse(built: &BuiltPe) -> pe::PeInfo {
        let info = pe::parse_bytes(&built.bytes);
        assert!(info.ok, "{:?}", info.error);
        let layout = &built.layout;
        let arch = match layout.format {
            Format::Pe32 => "x86",
            Format::Pe32Plus => "x64",
        };
        assert_eq!(
            (
                info.arch.as_str(),
                info.machine,
                info.image_base,
                info.entry_rva,
                info.size_of_image,
                info.size_of_headers,
                usize::from(info.n_sections),
            ),
            (
                arch,
                layout.machine,
                layout.image_base,
                layout.entry_rva,
                layout.size_of_image,
                layout.size_of_headers,
                layout.sections.len(),
            )
        );
        // `n_sections` is the COFF header's count; a section the parser
        // dropped would otherwise shorten the zip below without notice.
        assert_eq!(
            info.sections.len(),
            layout.sections.len(),
            "parsed sections {:?}",
            info.sections.iter().map(|s| &s.name).collect::<Vec<_>>()
        );
        for (parsed, placed) in info.sections.iter().zip(&layout.sections) {
            let flag = |bit: u32| placed.characteristics & bit != 0;
            assert_eq!(
                (
                    parsed.name.as_str(),
                    parsed.vaddr,
                    parsed.vsize,
                    parsed.raw_ptr,
                    parsed.raw_size,
                    parsed.readable,
                    parsed.writable,
                    parsed.executable,
                ),
                (
                    placed.name.as_str(),
                    placed.rva,
                    placed.virtual_size,
                    placed.raw_ptr,
                    placed.raw_size,
                    flag(SCN_MEM_READ),
                    flag(SCN_MEM_WRITE),
                    flag(SCN_MEM_EXECUTE),
                )
            );
        }
        info
    }

    /// `pe_metadata` with no warnings, reporting exactly the placed directories.
    fn metadata(built: &BuiltPe) -> Report {
        let snapshot = AnalysisSnapshot::from_bytes(built.bytes.clone());
        assert!(snapshot.pe.ok, "{:?}", snapshot.pe.error);
        let report = snapshot
            .pe_metadata(Cancellation::NEVER)
            .expect("cancellation is disabled");
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        let reported: Vec<_> = report
            .directories
            .iter()
            .map(|entry| (usize::from(entry.index), entry.span))
            .collect();
        let placed: Vec<_> = built
            .layout
            .directories
            .iter()
            .enumerate()
            .filter_map(|(index, entry)| entry.map(|entry| (index, Some(span(entry)))))
            .collect();
        assert_eq!(reported, placed);
        report
    }

    fn full(format: Format, dll: bool) -> BuiltPe {
        let mut builder = PeBuilder::new(format);
        if dll {
            builder.dll();
        }
        let text = builder.section(".text", &[0x90, 0x90, 0xc3, 0xcc, 0xc3], CODE);
        builder.section(".rdata", b"builder string\0", RDATA);
        builder.section_with_virtual_size(".data", &[1, 2, 3, 4], 0x1800, DATA);
        builder
            .entry(text, 0)
            .import(
                "KERNEL32.dll",
                &[
                    Import::Name {
                        hint: 0x15e,
                        name: "ExitProcess".into(),
                    },
                    Import::named("GetModuleHandleW"),
                ],
            )
            .import("WS2_32.dll", &[Import::Ordinal(115)])
            .library_name("builder.dll")
            .export("second", text, 4)
            .export("first", text, 2)
            .rcdata(101, b"embedded payload")
            .overlay(b"overlay bytes")
            .certificate(WIN_CERT_TYPE_X509, b"certificate body");
        builder.build()
    }

    #[test]
    fn every_variant_parses_and_reports_placed_metadata() {
        for format in FORMATS {
            for dll in [false, true] {
                let built = full(format, dll);
                let layout = &built.layout;
                let info = parse(&built);
                let names: Vec<_> = info.sections.iter().map(|s| s.name.as_str()).collect();
                assert_eq!(
                    names,
                    [".text", ".rdata", ".data", ".idata", ".edata", ".rsrc"]
                );
                assert_eq!(info.is_dll, dll);
                assert_eq!(info.entry_section.as_deref(), Some(".text"));
                assert_eq!(info.import_dlls, ["KERNEL32.dll", "WS2_32.dll"]);
                assert_eq!(info.import_func_count, 3);
                let present: Vec<_> = (0..DIRECTORY_COUNT)
                    .filter(|&index| layout.directories[index].is_some())
                    .collect();
                assert_eq!(
                    present,
                    [DIR_EXPORT, DIR_IMPORT, DIR_RESOURCE, DIR_SECURITY, DIR_IAT]
                );

                let report = metadata(&built);
                let text = layout.sections[0].rva;
                let exports = report.exports.expect("export directory");
                assert_eq!(exports.library.unwrap().text, "builder.dll");
                let entries: Vec<_> = exports
                    .entries
                    .iter()
                    .map(|export| {
                        let names: Vec<_> = export.names.iter().map(|n| n.text.as_str()).collect();
                        (
                            export.ordinal,
                            names,
                            export.target_rva,
                            export.kind,
                            export.address_entry.rva,
                        )
                    })
                    .collect();
                let expected: Vec<_> = layout
                    .exports
                    .iter()
                    .map(|export| {
                        (
                            export.ordinal,
                            vec![export.name.as_str()],
                            export.target_rva,
                            ExportKind::Code,
                            Some(export.address_entry_rva),
                        )
                    })
                    .collect();
                assert_eq!(entries, expected);
                assert_eq!(
                    layout
                        .exports
                        .iter()
                        .map(|e| e.target_rva)
                        .collect::<Vec<_>>(),
                    [text + 4, text + 2]
                );

                let fingerprint = report.import_fingerprint.expect("import fingerprint");
                assert_eq!(fingerprint.modules.len(), layout.imports.len());
                let width = format.pointer_size();
                for (module, placed) in fingerprint.modules.iter().zip(&layout.imports) {
                    assert_eq!(module.library, placed.library.to_ascii_lowercase());
                    assert_eq!(module.descriptor.rva, Some(placed.descriptor_rva));
                    assert_eq!(module.name.rva, Some(placed.name_rva));
                    assert_eq!(module.entries.len(), placed.slots.len());
                    for (entry, slot) in module.entries.iter().zip(&placed.slots) {
                        assert_eq!(entry.lookup.rva, Some(slot.lookup_rva));
                        assert_eq!(entry.slot_rva, Some(slot.slot_rva));
                        match (&entry.symbol, &slot.symbol) {
                            (
                                ImportSymbol::Name {
                                    text, hint, source, ..
                                },
                                Import::Name { hint: h, name },
                            ) => {
                                assert_eq!((text, hint, source.rva), (name, h, slot.hint_name_rva));
                            }
                            (ImportSymbol::Ordinal { ordinal }, Import::Ordinal(o)) => {
                                assert_eq!(ordinal, o);
                            }
                            other => panic!("symbol mismatch: {other:?}"),
                        }
                        let at = built.file_offset(slot.slot_rva, width).unwrap();
                        assert_eq!(read_pointer(&built.bytes, at, width), slot.value);
                    }
                }

                let rcdata = layout.rcdata.expect("rcdata");
                let [resource] = report.resources.as_slice() else {
                    panic!("{:?}", report.resources)
                };
                assert_eq!(
                    resource.path,
                    [
                        ResourceKey::Id(RT_RCDATA),
                        ResourceKey::Id(101),
                        ResourceKey::Id(RCDATA_LANGUAGE),
                    ]
                );
                assert_eq!(resource.payload, Some(span(rcdata)));
                assert_eq!(&built.bytes[rcdata.file_range()], b"embedded payload");

                let overlay = report.overlay.expect("overlay");
                assert_eq!(
                    overlay.span,
                    Span {
                        rva: None,
                        file_offset: layout.image_end,
                        size: built.bytes.len() - layout.image_end,
                    }
                );
                let placed_overlay = layout.overlay.unwrap();
                assert_eq!(placed_overlay.file_offset, layout.image_end);
                assert_eq!(&built.bytes[placed_overlay.file_range()], b"overlay bytes");

                let certificate = layout.certificate.unwrap();
                assert_eq!(certificate.file_range().end, built.bytes.len());
                let authenticode = report.authenticode.expect("certificate table");
                assert_eq!(authenticode.table, span(certificate));
                let [record] = authenticode.records.as_slice() else {
                    panic!("{:?}", authenticode.records)
                };
                assert_eq!(
                    (record.revision, record.certificate_type),
                    (WIN_CERT_REVISION_2_0, WIN_CERT_TYPE_X509)
                );
                let payload = record.payload.unwrap();
                let body = payload.file_offset..payload.file_offset + payload.size;
                assert_eq!(&built.bytes[body], b"certificate body");
            }
        }
    }

    #[test]
    fn minimal_and_reserved_empty_variants_parse() {
        for format in FORMATS {
            let mut builder = PeBuilder::new(format);
            let text = builder.section(".text", &[0xc3], CODE);
            builder.entry(text, 0);
            let built = builder.build();
            let info = parse(&built);
            assert_eq!(info.entry_section.as_deref(), Some(".text"));
            assert!(info.import_dlls.is_empty());
            let report = metadata(&built);
            assert!(report.directories.is_empty());
            assert!(report.overlay.is_none() && report.exports.is_none());
            assert!(report.resources.is_empty());
            assert_eq!(built.bytes.len(), built.layout.image_end);
        }

        // The local UPX canary's section table (suite plan T01 §2), with room
        // for its PackHeader at file offset 0x3e0.
        let mut builder = PeBuilder::pe32_plus();
        builder.reserve_headers(0x400);
        builder.section_with_virtual_size("UPX0", &[], 0x13000, 0xe000_0080);
        let upx1 = builder.section_with_virtual_size("UPX1", &[0xcc; 0x200], 0xe000, 0xe000_0040);
        builder.section("UPX2", &[0; 0x20], DATA);
        builder.entry(upx1, 0xcc20);
        let mut built = builder.build();
        let layout = &built.layout;
        assert_eq!(layout.size_of_headers, 0x400);
        assert!(layout.header_slack.contains(&0x3e0));
        assert_eq!(
            layout
                .sections
                .iter()
                .map(|s| (s.rva, s.raw_ptr, s.raw_size))
                .collect::<Vec<_>>(),
            [
                (0x1000, 0, 0),
                (0x14000, 0x400, 0x200),
                (0x22000, 0x600, 0x200)
            ]
        );
        assert_eq!((layout.entry_rva, layout.size_of_image), (0x20c20, 0x23000));
        assert!(
            built.bytes[layout.header_slack.clone()]
                .iter()
                .all(|&b| b == 0)
        );
        built.bytes[0x3e0..0x3e4].copy_from_slice(b"UPX!");
        let info = parse(&built);
        assert_eq!(info.entry_section.as_deref(), Some("UPX1"));
        assert!(info.sections[0].writable && info.sections[0].executable);
        metadata(&built);
    }

    #[test]
    fn certificate_only_overlay_is_exactly_the_certificate_table() {
        for format in FORMATS {
            let mut builder = PeBuilder::new(format);
            let text = builder.section(".text", &[0xc3], CODE);
            builder
                .entry(text, 0)
                .certificate(WIN_CERT_TYPE_X509, &[0x30, 0x03, 0x02, 0x01, 0x00]);
            let built = builder.build();
            parse(&built);
            let layout = &built.layout;
            let certificate = layout.certificate.unwrap();
            assert!(layout.overlay.is_none());
            assert_eq!(certificate.file_offset, layout.image_end);
            assert_eq!(certificate.file_range().end, built.bytes.len());
            let report = metadata(&built);
            assert_eq!(report.overlay.unwrap().span, span(certificate));
            assert_eq!(report.authenticode.unwrap().table, span(certificate));
        }
    }

    #[test]
    fn caller_directories_place_an_exception_table() {
        let mut builder = PeBuilder::pe32_plus();
        let text = builder.section(".text", &[0xc3; 0x20], CODE);
        let unwind = builder.section(".rdata", &[1, 0, 0, 0], RDATA);
        let (text_rva, unwind_rva) = (builder.section_rva(text), builder.section_rva(unwind));
        let mut pdata = Vec::new();
        for (start, end) in [(0, 0x10), (0x10, 0x20)] {
            for value in [text_rva + start, text_rva + end, unwind_rva] {
                pdata.extend_from_slice(&value.to_le_bytes());
            }
        }
        let table = builder.section(".pdata", &pdata, RDATA);
        builder
            .entry(text, 0)
            .directory(DIR_EXCEPTION, table, 0, pdata.len() as u32)
            .import("KERNEL32.dll", &[Import::named("ExitProcess")]);
        let built = builder.build();
        parse(&built);
        let placed = built.layout.directories[DIR_EXCEPTION].unwrap();
        assert_eq!(placed.rva, Some(builder.section_rva(table)));
        metadata(&built);
        let snapshot = AnalysisSnapshot::from_bytes(built.bytes);
        assert!(snapshot.x64_function_table.warnings.is_empty());
        assert_eq!(
            snapshot.x64_function_table.ranges,
            [
                X64FunctionRange {
                    start_rva: text_rva,
                    end_rva: text_rva + 0x10,
                },
                X64FunctionRange {
                    start_rva: text_rva + 0x10,
                    end_rva: text_rva + 0x20,
                },
            ]
        );
    }

    #[test]
    fn patch_and_mapped_image_follow_the_layout() {
        let mut built = full(Format::Pe32Plus, false);
        let slot = built.layout.imports[0].slots[0].slot_rva;
        built.patch(slot, &0x7ffd_1234_5678u64.to_le_bytes());
        let data = &built.layout.sections[2];
        assert_eq!(data.name, ".data");
        assert!(built.file_offset(data.rva + data.raw_size, 1).is_none());
        let image = built.mapped();
        let layout = &built.layout;
        assert_eq!(image.len(), layout.size_of_image as usize);
        let headers = layout.size_of_headers as usize;
        assert_eq!(image[..headers], built.bytes[..headers]);
        for section in &layout.sections {
            let (rva, raw) = (section.rva as usize, section.raw_ptr as usize);
            let size = section.raw_size as usize;
            assert_eq!(image[rva..rva + size], built.bytes[raw..raw + size]);
        }
        let zero_fill = data.rva as usize + data.raw_size as usize..data.rva as usize + 0x1800;
        assert!(image[zero_fill].iter().all(|&b| b == 0));
        assert_eq!(read_pointer(&image, slot as usize, 8), 0x7ffd_1234_5678);
        parse(&built);
    }

    #[test]
    fn identical_specs_build_identical_bytes() {
        for format in FORMATS {
            let first = full(format, true);
            let second = full(format, true);
            assert_eq!(first.bytes, second.bytes);
            assert_eq!(first.layout, second.layout);
        }
    }
}
