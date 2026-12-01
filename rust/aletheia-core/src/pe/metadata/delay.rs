use super::{Cancellation, Cancelled, Image, Span};
use crate::pe::{u16_le, u32_le};
use serde::{Deserialize, Serialize};

const DESCRIPTOR_BYTES: usize = 32;
const MAX_MODULES: usize = 256;
const MAX_SLOTS: usize = 8192;
const RVA_BASED: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelayModule {
    pub library: String,
    pub library_name: Span,
    pub descriptor: Span,
    pub rva_based: bool,
    pub lookup_rva: u32,
    pub iat_rva: u32,
    pub timestamp: u32,
    pub entries: Vec<DelayImport>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelayImport {
    pub lookup: Span,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot: Option<Span>,
    pub symbol: ImportSymbol,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ImportSymbol {
    Name {
        text: String,
        hint: u16,
        source: Span,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        demangled: Option<crate::symbols::DemangledName>,
    },
    Ordinal {
        ordinal: u16,
    },
}

pub(super) fn read(
    image: &Image<'_>,
    warnings: &mut Vec<String>,
    cancel: Cancellation<'_>,
) -> Result<Vec<DelayModule>, Cancelled> {
    let Some((data, directory)) = image.directory_data(13, DESCRIPTOR_BYTES, warnings) else {
        return Ok(Vec::new());
    };
    if !data.len().is_multiple_of(DESCRIPTOR_BYTES) {
        warnings.push("Delay import directory ends with an incomplete descriptor.".into());
    }
    let base_rva = directory.rva.expect("RVA-backed directory");
    let mut remaining = MAX_SLOTS;
    let mut modules = Vec::new();
    let mut terminated = false;
    let mut malformed = 0;
    for (index, descriptor) in data
        .as_chunks::<DESCRIPTOR_BYTES>()
        .0
        .iter()
        .take(MAX_MODULES)
        .enumerate()
    {
        cancel.check()?;
        if descriptor.iter().all(|&byte| byte == 0) {
            terminated = true;
            break;
        }
        let start = index * DESCRIPTOR_BYTES;
        let source = Span {
            rva: base_rva.checked_add(start as u32),
            file_offset: directory.file_offset + start,
            size: DESCRIPTOR_BYTES,
        };
        let Some(mut module) = module(image, descriptor, source) else {
            malformed += 1;
            continue;
        };
        read_entries(image, &mut module, &mut remaining, warnings, cancel)?;
        modules.push(module);
        if remaining == 0 {
            warnings.push(format!("Delay import lookup stopped at {MAX_SLOTS} slots."));
            break;
        }
    }
    if malformed != 0 {
        warnings.push(format!(
            "Skipped {malformed} malformed delay import descriptors."
        ));
    }
    if !terminated {
        warnings.push(format!("Delay import descriptor scan did not reach a terminator within its bounds or the {MAX_MODULES}-descriptor limit."));
    }
    Ok(modules)
}

fn address(image: &Image<'_>, value: u64, rva_based: bool) -> Option<u32> {
    let rva = if rva_based {
        u32::try_from(value).ok()?
    } else {
        image.va_to_rva(value)?
    };
    (rva != 0 && rva < image.pe.size_of_image).then_some(rva)
}

fn module(image: &Image<'_>, descriptor: &[u8], source: Span) -> Option<DelayModule> {
    let attributes = u32_le(descriptor, 0);
    if attributes & !RVA_BASED != 0 {
        return None;
    }
    let rva_based = attributes == RVA_BASED;
    let field = |offset| address(image, u64::from(u32_le(descriptor, offset)), rva_based);
    let (library, library_name) = image.label(field(4)?, usize::MAX)?;
    Some(DelayModule {
        library,
        library_name,
        descriptor: source,
        rva_based,
        lookup_rva: field(16)?,
        iat_rva: field(12)?,
        timestamp: u32_le(descriptor, 28),
        entries: Vec::new(),
    })
}

fn read_entries(
    image: &Image<'_>,
    module: &mut DelayModule,
    remaining: &mut usize,
    warnings: &mut Vec<String>,
    cancel: Cancellation<'_>,
) -> Result<(), Cancelled> {
    let width = image.pointer_size;
    let ordinal_bit = 1_u64 << (width * 8 - 1);
    let mut malformed = 0;
    let mut unbacked_slots = 0;
    let mut terminated = false;
    for index in 0..*remaining {
        cancel.check()?;
        let delta = (index * width) as u32;
        let Some((entry, lookup)) = module
            .lookup_rva
            .checked_add(delta)
            .and_then(|rva| image.read(rva, width))
        else {
            break;
        };
        let raw = image.pointer(entry, 0);
        if raw == 0 {
            terminated = true;
            break;
        }
        *remaining -= 1;
        let symbol = if raw & ordinal_bit != 0 {
            (raw & !(ordinal_bit | 0xffff) == 0).then_some(ImportSymbol::Ordinal {
                ordinal: raw as u16,
            })
        } else {
            address(image, raw, module.rva_based).and_then(|rva| name(image, rva))
        };
        let Some(mut symbol) = symbol else {
            malformed += 1;
            continue;
        };
        if let ImportSymbol::Name {
            text, demangled, ..
        } = &mut symbol
        {
            *demangled = crate::symbols::demangle(text);
        }
        let slot = module
            .iat_rva
            .checked_add(delta)
            .and_then(|rva| image.span(rva, width));
        if slot.is_none() {
            unbacked_slots += 1;
        }
        module.entries.push(DelayImport {
            lookup,
            slot,
            symbol,
        });
    }
    if !terminated {
        warnings.push(format!(
            "Delay import lookup for {} has no terminator within its file backing or slot budget.",
            module.library
        ));
    }
    if malformed != 0 || unbacked_slots != 0 {
        warnings.push(format!("Delay imports for {} had {malformed} malformed lookup entries and {unbacked_slots} unbacked address slots.", module.library));
    }
    Ok(())
}

pub(super) fn name(image: &Image<'_>, rva: u32) -> Option<ImportSymbol> {
    let name_rva = rva.checked_add(2)?;
    let (text, label) = image.label(name_rva, usize::MAX)?;
    let (bytes, source) = image.read(rva, 2 + label.size)?;
    Some(ImportSymbol::Name {
        demangled: None,
        text,
        hint: u16_le(bytes, 0),
        source,
    })
}
