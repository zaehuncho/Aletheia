//! Static directory inventory and file-backed PE metadata.

mod authenticode;
mod clr;
mod delay;
mod exports;
mod fingerprints;
mod go_build_info;
mod go_symbols;
mod msvc_rtti;
mod resources;
mod rust_panic;
mod stable_data;
mod tables;

use super::{PeInfo, codeview, image::Image};
use crate::cancellation::{Cancellation, Cancelled};
use serde::{Deserialize, Serialize};

pub use authenticode::{
    Authenticode, Certificate, CertificateRecord, DigestCheck, DigestStatus, Signer, TrustStatus,
};
pub use clr::{
    ClrAssembly, ClrAssemblyReference, ClrEntry, ClrHeader, ClrManifestResource, ClrMetadata,
    ClrMethod, ClrMethodKind, ClrModule, ClrName, ClrPInvokeImport, ClrPInvokeTarget, ClrReport,
    ClrResourceStorage, ClrStream, ClrTable, ClrType, IlBody, IlExceptionClause, IlExceptionKind,
};
#[allow(unused_imports, reason = "T19-M1 wires the metadata view")]
pub(crate) use clr::{CodedIndex, MetadataView, UserString, ViewError};
pub use delay::{DelayImport, DelayModule, ImportSymbol};
pub use exports::{Export, ExportKind, ExportName, Exports};
pub use fingerprints::{
    ImportEvidence, ImportFingerprint, ImportFingerprintModule, LinkerHint, RichEntry, RichHeader,
    ToolchainHints,
};
pub use go_build_info::{
    GoBuildEncoding, GoBuildInfo, GoBuildText, GoModule, GoModuleIdentity, GoSetting,
};
pub use go_symbols::{GoFunction, GoSource, GoSymbols, Layout as GoPclnLayout};
pub use msvc_rtti::{BaseClass, TypeName, VirtualSlot, VirtualTable};
pub use resources::{
    ExecutionLevel, FixedVersion, Manifest, ManifestEncoding, RequestedExecution, Resource,
    ResourceKey, Version, VersionString, VersionTranslation,
};
pub use rust_panic::{RustPanicLocation, RustPanics, RustRegistrySources, RustcSources};
pub(crate) use stable_data::has_stable_win64_data;
pub use tables::{GuardPointer, LoadConfig, Relocation, Tls, TlsCallback};

const DIRECTORY_NAMES: [&str; 16] = [
    "Export",
    "Import",
    "Resource",
    "Exception",
    "Certificate",
    "Base relocation",
    "Debug",
    "Architecture",
    "Global pointer",
    "TLS",
    "Load configuration",
    "Bound import",
    "Import address",
    "Delay import",
    "CLR",
    "Reserved",
];
const MAX_LABEL_BYTES: usize = 256;

/// Whether code decoded from disk has the same instruction bytes after
/// rebasing. Refuse a partial relocation inventory and any relocation that
/// can overlap executable sections.
pub(crate) fn has_stable_code(
    bytes: &[u8],
    pe: &PeInfo,
    cancel: Cancellation<'_>,
) -> Result<bool, Cancelled> {
    has_stable_code_and_range(bytes, pe, None, cancel)
}

/// A single Win64 loader write initializes this read-only slot. The slot
/// and its referencing code are stable under rebasing.
pub(crate) fn read_only_import_slot(
    bytes: &[u8],
    pe: &PeInfo,
    slot: u32,
    cancel: Cancellation<'_>,
) -> Result<bool, Cancelled> {
    let Some(end) = slot.checked_add(8) else {
        return Ok(false);
    };
    if !slot.is_multiple_of(8)
        || slot < pe.size_of_headers
        || end > pe.size_of_image
        || !super::unique_loader_slot(bytes, pe, slot)
    {
        return Ok(false);
    }
    let mut sections = pe.sections.iter().filter(|section| {
        let extent = section.vsize.max(section.raw_size);
        extent != 0
            && section.vaddr < end
            && u64::from(slot) < u64::from(section.vaddr) + u64::from(extent)
    });
    let Some(section) = sections.next() else {
        return Ok(false);
    };
    let mapped = if section.vsize == 0 {
        section.raw_size
    } else {
        section.vsize
    };
    if sections.next().is_some()
        || !section.readable
        || section.executable
        || section.writable
        || slot < section.vaddr
        || u64::from(end) > u64::from(section.vaddr) + u64::from(mapped)
        || super::rva_range(std::slice::from_ref(section), 0, slot, 8, bytes.len()).is_none()
    {
        return Ok(false);
    }
    let slot = u64::from(slot)..u64::from(end);
    if super::has_writable_image_page(pe, slot.start, slot.end) {
        return Ok(false);
    }
    has_stable_code_and_range(bytes, pe, Some(slot), cancel)
}

pub(crate) fn has_stable_code_and_range(
    bytes: &[u8],
    pe: &PeInfo,
    data: Option<std::ops::Range<u64>>,
    cancel: Cancellation<'_>,
) -> Result<bool, Cancelled> {
    let Some(image) = Image::new(bytes, pe) else {
        return Ok(false);
    };
    let Some((rva, size)) = image.directory(5) else {
        return Ok(true);
    };
    if image.span(rva, size).is_none() {
        return Ok(false);
    }
    let mut warnings = Vec::new();
    let relocations = tables::relocations(&image, &mut warnings, cancel)?;
    if !warnings.is_empty() {
        return Ok(false);
    }
    let mut stable_ranges: Vec<_> = pe
        .sections
        .iter()
        .filter(|section| section.executable)
        .map(|section| {
            let start = u64::from(section.vaddr);
            start..start + u64::from(section.vsize.max(section.raw_size))
        })
        .collect();
    let directory_start = u64::from(rva);
    stable_ranges.push(directory_start..directory_start + size as u64);
    stable_ranges.extend(data);
    for relocation in relocations {
        cancel.check()?;
        let width = match relocation.type_id {
            1 | 2 | 4 => 2,
            3 => 4,
            10 => 8,
            _ => return Ok(false),
        };
        let start = u64::from(relocation.target_rva);
        if stable_ranges
            .iter()
            .any(|section| start < section.end && section.start < start + width)
        {
            return Ok(false);
        }
    }
    Ok(true)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Span {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rva: Option<u32>,
    pub file_offset: usize,
    pub size: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Directory {
    pub index: u8,
    pub name: String,
    /// Directory value from the headers, in the address space indicated below.
    pub address: u32,
    pub size: usize,
    pub uses_file_offset: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub span: Option<Span>,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Overlay {
    pub span: Span,
    pub entropy: f64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Report {
    pub directories: Vec<Directory>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exports: Option<Exports>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub delay_imports: Vec<DelayModule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<Tls>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codeview: Option<codeview::Rsds>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub toolchain: Option<ToolchainHints>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub import_fingerprint: Option<ImportFingerprint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authenticode: Option<Authenticode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub load_config: Option<LoadConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relocations: Vec<Relocation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub msvc_rtti: Vec<VirtualTable>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub go_symbols: Option<GoSymbols>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub go_build_info: Option<GoBuildInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rust_panics: Option<RustPanics>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resources: Vec<Resource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clr: Option<ClrReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overlay: Option<Overlay>,
    pub warnings: Vec<String>,
}

pub(crate) fn msvc_virtual_tables(
    bytes: &[u8],
    pe: &PeInfo,
    cancel: Cancellation<'_>,
) -> Result<Vec<VirtualTable>, Cancelled> {
    cancel.check()?;
    let Some(image) = Image::new(bytes, pe) else {
        return Ok(Vec::new());
    };
    let mut warnings = Vec::new();
    let relocations = tables::relocations(&image, &mut warnings, cancel)?;
    msvc_rtti::read(&image, &relocations, &mut warnings, cancel)
}

pub(crate) fn inspect(
    bytes: &[u8],
    pe: &PeInfo,
    cancel: Cancellation<'_>,
) -> Result<Report, Cancelled> {
    cancel.check()?;
    let mut report = Report::default();
    let Some(image) = Image::new(bytes, pe) else {
        report
            .warnings
            .push("PE directory analysis requires a valid image header.".into());
        return Ok(report);
    };
    let mut image_end = pe.size_of_headers as usize;
    for section in &pe.sections {
        if section.raw_size != 0 {
            image_end =
                image_end.max((section.raw_ptr as usize).saturating_add(section.raw_size as usize));
        }
    }
    for (index, name) in DIRECTORY_NAMES.into_iter().enumerate() {
        cancel.check()?;
        let Some((address, size)) = image.directory(index) else {
            continue;
        };
        let uses_file_offset = index == 4;
        let span = match (index, size) {
            (4, 1..) => (address as usize >= image_end && address.is_multiple_of(8))
                .then(|| file_span(bytes, address as usize, size))
                .flatten(),
            // Global Ptr declares size zero even when its RVA is present.
            (8, 0) => image.span(address, 1),
            _ => image.span(address, size),
        };
        if span.is_none() {
            report.warnings.push(format!(
                "{name} directory has invalid bounds or ambiguous file backing."
            ));
        }
        report.directories.push(Directory {
            index: index as u8,
            name: name.into(),
            address,
            size,
            uses_file_offset,
            span,
        });
    }
    if image_end < bytes.len() {
        let tail = &bytes[image_end..];
        report.overlay = Some(Overlay {
            span: Span {
                rva: None,
                file_offset: image_end,
                size: tail.len(),
            },
            entropy: super::shannon_entropy_cancellable(tail, cancel)?,
        });
    }
    report.exports = exports::read(&image, &mut report.warnings, cancel)?;
    report.delay_imports = delay::read(&image, &mut report.warnings, cancel)?;
    report.toolchain = fingerprints::toolchain(&image, &mut report.warnings, cancel)?;
    report.import_fingerprint = fingerprints::imports(&image, &mut report.warnings, cancel)?;
    if let Some(span) = report
        .directories
        .iter()
        .find(|entry| entry.index == 4)
        .and_then(|entry| entry.span)
    {
        report.authenticode = Some(authenticode::read(
            &image,
            span,
            &mut report.warnings,
            cancel,
        )?);
    }
    report.tls = tables::tls(&image, &mut report.warnings, cancel)?;
    report.load_config = tables::load_config(&image, &mut report.warnings);
    let previous_warnings = report.warnings.len();
    report.relocations = tables::relocations(&image, &mut report.warnings, cancel)?;
    let relocation_scan_capped = report.warnings[previous_warnings..]
        .iter()
        .any(|warning| warning.starts_with("Base relocation scan stopped at "));
    report.rust_panics = rust_panic::read(
        &image,
        &report.relocations,
        relocation_scan_capped,
        &mut report.warnings,
        cancel,
    )?;
    report.msvc_rtti = msvc_rtti::read(&image, &report.relocations, &mut report.warnings, cancel)?;
    report.go_symbols = go_symbols::read(&image, &mut report.warnings, cancel)?;
    report.go_build_info = go_build_info::read(&image, &mut report.warnings, cancel)?;
    report.resources = resources::read(&image, &mut report.warnings, cancel)?;
    report.clr = clr::read(&image, &mut report.warnings, cancel)?;
    match codeview::read(bytes, pe) {
        Ok(codeview) => report.codeview = codeview,
        Err(error) => report.warnings.push(error.to_string()),
    }
    cancel.check()?;
    Ok(report)
}

fn file_span(bytes: &[u8], file_offset: usize, size: usize) -> Option<Span> {
    bytes.get(file_offset..file_offset.checked_add(size)?)?;
    (size != 0).then_some(Span {
        rva: None,
        file_offset,
        size,
    })
}

impl<'a> Image<'a> {
    fn span(&self, rva: u32, size: usize) -> Option<Span> {
        if size == 0 || u64::from(rva).checked_add(size as u64)? > 1u64 << 32 {
            return None;
        }
        codeview::mapped_offset(self.bytes, self.pe, rva, size).map(|file_offset| Span {
            rva: Some(rva),
            file_offset,
            size,
        })
    }

    fn read(&self, rva: u32, size: usize) -> Option<(&'a [u8], Span)> {
        let span = self.span(rva, size)?;
        Some((&self.bytes[span.file_offset..span.file_offset + size], span))
    }

    fn label(&self, rva: u32, limit: usize) -> Option<(String, Span)> {
        let data = self.backed_region(rva, 1)?;
        let bound = data.len().min(limit).min(MAX_LABEL_BYTES + 1);
        let end = data[..bound].iter().position(|&byte| byte == 0)?;
        if end == 0 || data[..end].iter().any(|byte| !(0x20..=0x7e).contains(byte)) {
            return None;
        }
        let span = self.span(rva, end + 1)?;
        Some((String::from_utf8_lossy(&data[..end]).into_owned(), span))
    }

    fn directory_data(
        &self,
        index: usize,
        minimum: usize,
        warnings: &mut Vec<String>,
    ) -> Option<(&'a [u8], Span)> {
        let (rva, size) = self.directory(index)?;
        if size < minimum {
            warnings.push(format!(
                "{} directory is shorter than its header.",
                DIRECTORY_NAMES[index]
            ));
            return None;
        }
        // Directory inventory already reports invalid mappings.
        self.read(rva, size)
    }
}

#[cfg(test)]
mod tests;
