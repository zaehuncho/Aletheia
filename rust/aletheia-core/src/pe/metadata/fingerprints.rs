use super::{Cancellation, Cancelled, Image, ImportSymbol, Span, delay, file_span};
use crate::pe::{ImportRecord, u32_le, visit_imports};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const DOS_HEADER_BYTES: usize = 0x40;
const MAX_STUB_BYTES: usize = 64 * 1024;
const MAX_RICH_ENTRIES: usize = 256;
const DANS: u32 = u32::from_le_bytes(*b"DanS");
const IMPORT_DESCRIPTOR_BYTES: usize = 20;
const IMPORT_FINGERPRINT_SCHEME: &str = "aletheia-import-set-v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolchainHints {
    pub linker: LinkerHint,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rich: Option<RichHeader>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkerHint {
    pub major: u8,
    pub minor: u8,
    pub source: Span,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RichHeader {
    pub source: Span,
    pub xor_key: u32,
    pub checksum_matches: bool,
    pub entries: Vec<RichEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RichEntry {
    pub product_id: u16,
    pub build: u16,
    pub count: u32,
    pub source: Span,
}

pub(super) fn toolchain(
    image: &Image<'_>,
    warnings: &mut Vec<String>,
    cancel: Cancellation<'_>,
) -> Result<Option<ToolchainHints>, Cancelled> {
    let bytes = image.bytes;
    let pe_offset = u32_le(bytes, 0x3c) as usize;
    let Some(linker_source) = pe_offset
        .checked_add(26)
        .and_then(|offset| file_span(bytes, offset, 2))
    else {
        return Ok(None);
    };
    let linker = LinkerHint {
        major: bytes[linker_source.file_offset],
        minor: bytes[linker_source.file_offset + 1],
        source: linker_source,
    };
    let rich = read_rich(bytes, pe_offset, warnings, cancel)?;
    Ok(Some(ToolchainHints { linker, rich }))
}

fn read_rich(
    bytes: &[u8],
    pe_offset: usize,
    warnings: &mut Vec<String>,
    cancel: Cancellation<'_>,
) -> Result<Option<RichHeader>, Cancelled> {
    if pe_offset > MAX_STUB_BYTES {
        warnings.push("DOS stub exceeded the 64 KiB Rich header scan budget.".into());
        return Ok(None);
    }
    let mut found_marker = false;
    let mut header = None;
    let Some(stub) = bytes.get(..pe_offset) else {
        return Ok(None);
    };
    for footer in (DOS_HEADER_BYTES..stub.len().saturating_sub(7)).step_by(4) {
        cancel.check()?;
        if &stub[footer..footer + 4] != b"Rich" {
            continue;
        }
        found_marker = true;
        let xor_key = u32_le(stub, footer + 4);
        let decode = |offset| u32_le(stub, offset) ^ xor_key;
        let max_entries = footer.saturating_sub(DOS_HEADER_BYTES + 16) / 8;
        for entries in 0..=max_entries.min(MAX_RICH_ENTRIES) {
            let Some(begin) = footer
                .checked_sub(16 + entries * 8)
                .filter(|&begin| begin >= DOS_HEADER_BYTES)
            else {
                break;
            };
            if decode(begin) != DANS
                || [4, 8, 12]
                    .into_iter()
                    .any(|delta| decode(begin + delta) != 0)
            {
                continue;
            }
            if header.is_some() {
                warnings.push(
                    "More than one structurally valid Rich header candidate was found.".into(),
                );
                return Ok(None);
            }
            let mut checksum = begin as u32;
            for (offset, &byte) in stub[..begin].iter().enumerate() {
                if !(0x3c..0x40).contains(&offset) {
                    checksum = checksum.wrapping_add(u32::from(byte).rotate_left(offset as u32));
                }
            }
            let mut decoded = Vec::with_capacity(entries);
            for offset in (begin + 16..footer).step_by(8) {
                let comp_id = decode(offset);
                let count = decode(offset + 4);
                checksum = checksum.wrapping_add(comp_id.rotate_left(count));
                decoded.push(RichEntry {
                    product_id: (comp_id >> 16) as u16,
                    build: comp_id as u16,
                    count,
                    source: file_span(stub, offset, 8).expect("bounded Rich entry"),
                });
            }
            header = Some(RichHeader {
                source: file_span(stub, begin, footer + 8 - begin).expect("bounded Rich header"),
                xor_key,
                checksum_matches: checksum == xor_key,
                entries: decoded,
            });
        }
    }
    if found_marker && header.is_none() {
        warnings
            .push("Rich marker has no valid header within the DOS stub and entry budget.".into());
    }
    Ok(header)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportFingerprint {
    pub scheme: String,
    pub sha256: String,
    pub entry_count: usize,
    pub source: Span,
    pub modules: Vec<ImportFingerprintModule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportFingerprintModule {
    pub library: String,
    pub descriptor: Span,
    pub name: Span,
    pub entry_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entries: Vec<ImportEvidence>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportEvidence {
    pub lookup: Span,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot_rva: Option<u32>,
    pub symbol: ImportSymbol,
}

pub(super) fn imports(
    image: &Image<'_>,
    warnings: &mut Vec<String>,
    cancel: Cancellation<'_>,
) -> Result<Option<ImportFingerprint>, Cancelled> {
    let Some((_, directory)) = image.directory_data(1, IMPORT_DESCRIPTOR_BYTES, warnings) else {
        return Ok(None);
    };
    let mut modules = Vec::new();
    let mut symbols = Vec::new();
    let mut module = None;
    let mut malformed = false;
    const MAX_IMPORT_EVIDENCE: usize = 4096;
    let mut evidence_left = MAX_IMPORT_EVIDENCE;
    let ordinal_bit = 1_u64 << (8 * image.pointer_size - 1);
    let width = image.pointer_size;
    let walk = visit_imports(
        image.bytes,
        &image.pe.sections,
        image.pe.size_of_headers,
        (
            directory.rva.expect("RVA-backed import directory"),
            directory.size as u32,
        ),
        width == 8,
        cancel,
        |record| match record {
            ImportRecord::Library {
                name_rva,
                descriptor_rva,
                bound_iat_fallback,
                ..
            } => {
                module = None;
                let evidence = image
                    .label(name_rva, 256)
                    .zip(image.span(descriptor_rva, IMPORT_DESCRIPTOR_BYTES));
                if let Some(((library, name), descriptor)) = evidence
                    && !bound_iat_fallback
                {
                    module = Some(modules.len());
                    modules.push(ImportFingerprintModule {
                        library: library.to_ascii_lowercase(),
                        descriptor,
                        name,
                        entry_count: 0,
                        entries: Vec::new(),
                    });
                } else {
                    malformed = true;
                }
            }
            ImportRecord::Thunk {
                lookup_rva,
                slot,
                entry,
                ..
            } => {
                if let Some(index) = module
                    && let Some(lookup) = image.span(lookup_rva, width)
                    && let Some(symbol) = symbol(image, entry, ordinal_bit)
                {
                    modules[index].entry_count += 1;
                    if evidence_left != 0 {
                        modules[index].entries.push(ImportEvidence {
                            lookup,
                            slot_rva: (slot != 0).then_some(slot),
                            symbol: symbol.clone(),
                        });
                        evidence_left -= 1;
                    }
                    let key = match symbol {
                        ImportSymbol::Name { text, .. } => Ok(text),
                        ImportSymbol::Ordinal { ordinal } => Err(ordinal),
                    };
                    symbols.push((index, key));
                } else {
                    malformed = true;
                }
            }
            ImportRecord::LookupEnd(rva) => malformed |= image.span(rva, width).is_none(),
        },
    )?;
    if malformed || walk.descriptor_terminator.is_none() || walk.incomplete_lookups != 0 {
        warnings.push("Import fingerprint unavailable because descriptors or lookup entries were incomplete, malformed, or bound without lookup names.".into());
        return Ok(None);
    }
    if symbols.is_empty() {
        return Ok(None);
    }
    cancel.check()?;
    // Sorting erases descriptor/thunk order but keeps repeated entries.
    symbols.sort_unstable_by(|(left_module, left), (right_module, right)| {
        (&modules[*left_module].library, left).cmp(&(&modules[*right_module].library, right))
    });
    let entry_count = symbols.len();
    let mut hash = Sha256::new();
    hash.update(IMPORT_FINGERPRINT_SCHEME.as_bytes());
    hash.update([0]);
    hash.update((entry_count as u32).to_le_bytes());
    for (index, symbol) in symbols {
        cancel.check()?;
        hash_text(&mut hash, &modules[index].library);
        match symbol {
            Ok(name) => {
                hash.update([0]);
                hash_text(&mut hash, &name);
            }
            Err(ordinal) => {
                hash.update([1]);
                hash.update(ordinal.to_le_bytes());
            }
        }
    }
    Ok(Some(ImportFingerprint {
        scheme: IMPORT_FINGERPRINT_SCHEME.into(),
        sha256: format!("{:x}", hash.finalize()),
        entry_count,
        source: directory,
        modules,
    }))
}

fn hash_text(hash: &mut Sha256, name: &str) {
    // The label reader caps the length at 256 ASCII characters.
    hash.update((name.len() as u16).to_le_bytes());
    hash.update(name.as_bytes());
}

fn symbol(image: &Image<'_>, value: u64, ordinal_bit: u64) -> Option<ImportSymbol> {
    if value & ordinal_bit != 0 {
        return (value & !(ordinal_bit | 0xffff) == 0).then_some(ImportSymbol::Ordinal {
            ordinal: value as u16,
        });
    }
    delay::name(image, u32::try_from(value).ok()?)
}
