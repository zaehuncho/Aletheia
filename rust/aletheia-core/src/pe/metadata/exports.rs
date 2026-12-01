use super::{Cancellation, Cancelled, Image, Span};
use crate::pe::{u16_le, u32_le};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const MAX_EXPORTS: usize = 4096;
const MAX_EXPORT_NAMES: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Exports {
    pub header: Span,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub library: Option<ExportName>,
    pub declared_address_count: u32,
    pub declared_name_count: u32,
    pub entries: Vec<Export>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Export {
    pub ordinal: u32,
    pub names: Vec<ExportName>,
    pub address_entry: Span,
    pub target_rva: u32,
    pub kind: ExportKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<Span>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forwarder: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportName {
    pub text: String,
    pub source: Span,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub demangled: Option<crate::symbols::DemangledName>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportKind {
    Code,
    Data,
    Forwarder,
    Unbacked,
}

pub(super) fn read(
    image: &Image<'_>,
    warnings: &mut Vec<String>,
    cancel: Cancellation<'_>,
) -> Result<Option<Exports>, Cancelled> {
    let Some((data, directory)) = image.directory_data(0, 40, warnings) else {
        return Ok(None);
    };
    let dir_rva = directory.rva.expect("RVA-backed directory");
    let address_count = u32_le(data, 20);
    let name_count = u32_le(data, 24);
    let address_rva = u32_le(data, 28);
    let addresses = read_table(
        image,
        address_rva,
        address_count,
        4,
        MAX_EXPORTS,
        "Export address table",
        warnings,
    );
    let name_rva = u32_le(data, 32);
    let ordinal_rva = u32_le(data, 36);
    let names = read_table(
        image,
        name_rva,
        name_count,
        4,
        MAX_EXPORT_NAMES,
        "Export name table",
        warnings,
    );
    let ordinals = read_table(
        image,
        ordinal_rva,
        name_count,
        2,
        MAX_EXPORT_NAMES,
        "Export name ordinal table",
        warnings,
    );
    let mut by_ordinal = BTreeMap::<usize, Vec<ExportName>>::new();
    let mut invalid_names = 0;
    for (pointer, ordinal) in names
        .as_chunks::<4>()
        .0
        .iter()
        .zip(ordinals.as_chunks::<2>().0)
    {
        cancel.check()?;
        let index = usize::from(u16_le(ordinal, 0));
        if index >= address_count as usize {
            invalid_names += 1;
        } else if index < addresses.len() / 4 {
            if let Some((text, source)) = image.label(u32_le(pointer, 0), usize::MAX) {
                by_ordinal.entry(index).or_default().push(ExportName {
                    demangled: crate::symbols::demangle(&text),
                    text,
                    source,
                });
            } else {
                invalid_names += 1;
            }
        }
    }
    if invalid_names != 0 {
        warnings.push(format!(
            "Skipped {invalid_names} malformed export names or ordinal mappings."
        ));
    }
    let library = image
        .label(u32_le(data, 12), usize::MAX)
        .map(|(text, source)| ExportName {
            text,
            source,
            demangled: None,
        });
    if library.is_none() && u32_le(data, 12) != 0 {
        warnings.push("The export library name is invalid or unbacked.".into());
    }
    let ordinal_base = u32_le(data, 16);
    let mut entries = Vec::new();
    let mut bad_targets = 0;
    let mut bad_ordinals = 0;
    for (index, address) in addresses.as_chunks::<4>().0.iter().enumerate() {
        cancel.check()?;
        let target_rva = u32_le(address, 0);
        if target_rva == 0 {
            continue; // Unused address table slot.
        }
        let Some(ordinal) = ordinal_base.checked_add(index as u32) else {
            bad_ordinals += 1;
            continue;
        };
        let Some(address_entry) = address_rva
            .checked_add(index as u32 * 4)
            .and_then(|rva| image.span(rva, 4))
        else {
            break;
        };
        let mut forwarder = None;
        let relative = target_rva.checked_sub(dir_rva).map(|rva| rva as usize);
        let (kind, target) = if let Some(relative) =
            relative.filter(|&offset| offset < directory.size)
        {
            let span = image
                .label(target_rva, directory.size - relative)
                .map(|(text, source)| {
                    forwarder = Some(text);
                    source
                });
            (ExportKind::Forwarder, span)
        } else {
            let span = image.span(target_rva, 1);
            let kind = if span.is_none() {
                ExportKind::Unbacked
            } else if image.executable(target_rva) {
                ExportKind::Code
            } else {
                ExportKind::Data
            };
            (kind, span)
        };
        if target.is_none() {
            bad_targets += 1;
        }
        entries.push(Export {
            ordinal,
            names: by_ordinal.remove(&index).unwrap_or_default(),
            address_entry,
            target_rva,
            kind,
            target,
            forwarder,
        });
    }
    if bad_targets != 0 {
        warnings.push(format!(
            "{bad_targets} export targets are invalid, ambiguous, or lack file backing."
        ));
    }
    if bad_ordinals != 0 {
        warnings.push(format!(
            "Skipped {bad_ordinals} exports with overflowing ordinals."
        ));
    }
    Ok(Some(Exports {
        header: Span {
            size: 40,
            ..directory
        },
        library,
        declared_address_count: address_count,
        declared_name_count: name_count,
        entries,
    }))
}

fn read_table<'a>(
    image: &Image<'a>,
    rva: u32,
    count: u32,
    stride: usize,
    cap: usize,
    label: &str,
    warnings: &mut Vec<String>,
) -> &'a [u8] {
    if count == 0 {
        return &[];
    }
    let requested = (count as usize).min(cap);
    let backed = image
        .backed_region(rva, stride)
        .map_or(0, |data| data.len() / stride);
    let available = requested.min(backed);
    if available < requested {
        warnings.push(format!(
            "{label} is truncated or unmapped after {available} of {count} records."
        ));
    } else if requested < count as usize {
        warnings.push(format!("{label} scan stopped at {cap} records."));
    }
    if available == 0 {
        return &[];
    }
    match image.read(rva, available * stride) {
        Some((data, _)) => data,
        None => {
            warnings.push(format!("{label} has ambiguous file backing."));
            &[]
        }
    }
}
