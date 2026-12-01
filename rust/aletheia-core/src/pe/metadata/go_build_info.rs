//! Go linker build metadata from original, file-backed PE bytes.

use super::{Image, Span};
use crate::cancellation::{Cancellation, Cancelled};
use serde::{Deserialize, Serialize};

const MAGIC: &[u8] = b"\xff Go buildinf:";
const MODULE_START: &[u8] = b"\x30\x77\xaf\x0c\x92\x74\x08\x02\x41\xe1\xc1\x07\xe6\xd6\x18\xe6";
const MODULE_END: &[u8] = b"\xf9\x32\x43\x31\x86\x18\x20\x72\x00\x82\x42\x10\x41\x16\xd8\xf2";
const HEADER_SIZE: usize = 32;
const SEARCH_LIMIT: usize = 8 * 1024 * 1024;
const VERSION_LIMIT: usize = 1024;
const MODULE_LIMIT: usize = 512 * 1024;
const RECORD_LIMIT: usize = 8192;
const MAX_RECORD_BYTES: usize = 8192;
const MAX_CANDIDATES: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GoBuildEncoding {
    Pointer,
    Inline,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoBuildInfo {
    pub header: Span,
    pub encoding: GoBuildEncoding,
    pub version: GoBuildText,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module_data: Option<Span>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<GoBuildText>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub main_module: Option<GoModule>,
    pub dependencies: Vec<GoModule>,
    pub settings: Vec<GoSetting>,
    pub skipped_records: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoBuildText {
    pub text: String,
    pub source: Span,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoModuleIdentity {
    pub path: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checksum: Option<String>,
    pub source: Span,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoModule {
    #[serde(flatten)]
    pub identity: GoModuleIdentity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replacement: Option<GoModuleIdentity>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoSetting {
    pub key: String,
    pub value: String,
    pub source: Span,
}

struct Raw<'a> {
    report: GoBuildInfo,
    module: Option<(&'a [u8], Span)>,
    invalid_module: bool,
}

pub(super) fn read(
    image: &Image<'_>,
    warnings: &mut Vec<String>,
    cancel: Cancellation<'_>,
) -> Result<Option<GoBuildInfo>, Cancelled> {
    cancel.check()?;
    const DATA_FLAGS: u32 = 0xc000_0040;
    const ALIGN_FLAGS: u32 = 0x00f0_0000;
    let Some((_, section)) = image
        .pe
        .sections
        .iter()
        .enumerate()
        .find(|(index, section)| {
            section.vaddr != 0
                && section.raw_size != 0
                && image
                    .section_characteristics(*index)
                    .map(|flags| flags & !ALIGN_FLAGS)
                    == Some(DATA_FLAGS)
        })
    else {
        return Ok(None);
    };
    let scan_size = section.vsize.min(section.raw_size) as usize;
    let Some(region) = image.backed_region(section.vaddr, HEADER_SIZE) else {
        return Ok(None);
    };
    let size = scan_size.min(region.len());
    let scan = &region[..size.min(SEARCH_LIMIT)];
    let mut confirmed = None;
    let mut invalid = 0;
    for (candidate_index, offset) in memchr::memmem::find_iter(scan, MAGIC)
        .filter(|offset| (u64::from(section.vaddr) + *offset as u64).is_multiple_of(16))
        .enumerate()
    {
        cancel.check()?;
        if candidate_index == MAX_CANDIDATES {
            warnings.push("Go build information exceeded its candidate limit.".into());
            return Ok(None);
        }
        let Some(rva) = section.vaddr.checked_add(offset as u32) else {
            break;
        };
        if let Some(candidate) = candidate(image, rva) {
            if confirmed.is_some() {
                warnings.push(
                    "Multiple file-backed Go build headers are valid; their identity is ambiguous."
                        .into(),
                );
                return Ok(None);
            }
            confirmed = Some(candidate);
        } else {
            invalid += 1;
        }
    }
    if invalid > 0 {
        warnings.push(format!(
            "{invalid} aligned Go build header candidate(s) had invalid or unsupported fields."
        ));
    }
    if size > SEARCH_LIMIT && confirmed.is_none() {
        warnings.push("Go build information search reached its 8 MiB data limit.".into());
    }
    let Some(mut confirmed) = confirmed else {
        return Ok(None);
    };
    if confirmed.invalid_module {
        warnings.push(
            "Go version was recovered but its module information has invalid bounds or framing."
                .into(),
        );
    }
    if let Some((module, span)) = confirmed.module {
        parse_records(&mut confirmed.report, module, span, cancel)?;
        if confirmed.report.skipped_records > 0 {
            warnings.push(format!(
                "{} Go build records were invalid, unsupported, or beyond display limits.",
                confirmed.report.skipped_records
            ));
        }
    }
    Ok(Some(confirmed.report))
}

fn candidate<'a>(image: &Image<'a>, rva: u32) -> Option<Raw<'a>> {
    let (header, source) = image.read(rva, HEADER_SIZE)?;
    let (encoding, (version, version_span), module) = match header[15] {
        0 if usize::from(header[14]) == image.pointer_size => {
            let version = pointer_string(image, image.pointer(header, 16), VERSION_LIMIT)??;
            let module_address = image.pointer(header, 16 + image.pointer_size);
            let module = pointer_string(image, module_address, MODULE_LIMIT)
                .or_else(|| zero_filled_descriptor(image, module_address).then_some(None));
            (GoBuildEncoding::Pointer, version, module)
        }
        2 => {
            let start = rva.checked_add(HEADER_SIZE as u32)?;
            let (version, next) = inline_string(image, start, VERSION_LIMIT)?;
            let module = inline_string(image, next, MODULE_LIMIT).map(|(bytes, _)| bytes);
            (GoBuildEncoding::Inline, version?, module)
        }
        _ => return None,
    };
    let version = std::str::from_utf8(version).ok()?;
    let named_release = version
        .strip_prefix("go")
        .and_then(|rest| rest.as_bytes().first())
        .is_some_and(u8::is_ascii_digit);
    if !(named_release || version.starts_with("devel "))
        || version.bytes().any(|byte| !(0x20..=0x7e).contains(&byte))
    {
        return None;
    }
    let mut invalid_module = module.is_none();
    let module = module.flatten().and_then(|(data, span)| {
        let framed = data
            .strip_prefix(MODULE_START)
            .and_then(|data| data.strip_suffix(MODULE_END))
            .filter(|body| body.is_empty() || body.ends_with(b"\n"));
        invalid_module = framed.is_none();
        let body = framed?;
        let source = subspan(span, MODULE_START.len(), body.len())?;
        Some((body, source))
    });
    let report = GoBuildInfo {
        header: source,
        encoding,
        version: GoBuildText {
            text: version.to_owned(),
            source: version_span,
        },
        module_data: module.map(|(_, span)| span),
        package: None,
        main_module: None,
        dependencies: Vec::new(),
        settings: Vec::new(),
        skipped_records: 0,
    };
    Some(Raw {
        report,
        module,
        invalid_module,
    })
}

type BackedString<'a> = Option<(&'a [u8], Span)>;

/// Legacy builds without module records can leave the optional Go string in BSS.
fn zero_filled_descriptor(image: &Image<'_>, address: u64) -> bool {
    let Some(start) = image.va_to_rva(address).map(u64::from) else {
        return false;
    };
    let end = start + 2 * image.pointer_size as u64;
    if start < u64::from(image.pe.size_of_headers) {
        return false;
    }
    let mut matches = image.pe.sections.iter().filter(|section| {
        let base = u64::from(section.vaddr);
        start < base + u64::from(section.vsize.max(section.raw_size)) && base < end
    });
    matches.next().is_some_and(|section| {
        let base = u64::from(section.vaddr);
        section.writable
            && start >= base + u64::from(section.raw_size)
            && end <= base + u64::from(section.vsize)
    }) && matches.next().is_none()
}

fn pointer_string<'a>(image: &Image<'a>, address: u64, limit: usize) -> Option<BackedString<'a>> {
    if address == 0 {
        return Some(None);
    }
    let (header, _) = image.read(image.va_to_rva(address)?, image.pointer_size * 2)?;
    let size = usize::try_from(image.pointer(header, image.pointer_size)).ok()?;
    if size > limit {
        return None;
    }
    if size == 0 {
        return Some(None);
    }
    image
        .read(image.va_to_rva(image.pointer(header, 0))?, size)
        .map(Some)
}

fn inline_string<'a>(image: &Image<'a>, rva: u32, limit: usize) -> Option<(BackedString<'a>, u32)> {
    let (size, prefix) = varint(image.backed_region(rva, 1)?)?;
    if size > limit {
        return None;
    }
    image.span(rva, prefix.checked_add(size)?)?;
    let start = rva.checked_add(prefix as u32)?;
    let end = start.checked_add(size as u32)?;
    let data = if size == 0 {
        None
    } else {
        Some(image.read(start, size)?)
    };
    Some((data, end))
}

fn varint(bytes: &[u8]) -> Option<(usize, usize)> {
    let mut value = 0_u64;
    for (index, &byte) in bytes.iter().take(10).enumerate() {
        if index == 9 && byte > 1 {
            return None;
        }
        value |= u64::from(byte & 0x7f) << (index * 7);
        if byte < 0x80 {
            return Some((usize::try_from(value).ok()?, index + 1));
        }
    }
    None
}

fn subspan(span: Span, offset: usize, size: usize) -> Option<Span> {
    if size == 0 || offset.checked_add(size)? > span.size {
        return None;
    }
    Some(Span {
        rva: Some(span.rva?.checked_add(u32::try_from(offset).ok()?)?),
        file_offset: span.file_offset.checked_add(offset)?,
        size,
    })
}

/// Index into the recognized record immediately preceding a replacement row.
enum ModulePosition {
    Main,
    Dependency(usize),
}

fn parse_records(
    report: &mut GoBuildInfo,
    data: &[u8],
    span: Span,
    cancel: Cancellation<'_>,
) -> Result<(), Cancelled> {
    let mut offset = 0;
    let mut preceding = None;
    for (index, line) in data.split_inclusive(|&byte| byte == b'\n').enumerate() {
        if index.is_multiple_of(256) {
            cancel.check()?;
        }
        let start = offset;
        offset += line.len();
        let parent = preceding.take();
        let Some(line) = line.strip_suffix(b"\n") else {
            report.skipped_records += 1;
            break;
        };
        if let Some((line, source)) = subspan(span, start, line.len())
            .and_then(|source| std::str::from_utf8(line).ok().map(|line| (line, source)))
            .filter(|(line, _)| index < RECORD_LIMIT && line.len() <= MAX_RECORD_BYTES)
            && let Some((kind, value)) = line.split_once('\t')
        {
            match kind {
                "path" if report.package.is_none() && text(value, false) => {
                    report.package = Some(GoBuildText {
                        text: value.into(),
                        source,
                    });
                    continue;
                }
                "mod" | "dep" if let Some(identity) = module_identity(value, source) => {
                    let module = GoModule {
                        identity,
                        replacement: None,
                    };
                    if kind == "mod" {
                        if report.main_module.is_some() {
                            report.skipped_records += 1;
                            continue;
                        }
                        report.main_module = Some(module);
                        preceding = Some(ModulePosition::Main);
                    } else {
                        preceding = Some(ModulePosition::Dependency(report.dependencies.len()));
                        report.dependencies.push(module);
                    }
                    continue;
                }
                "=>" if let Some(identity) = module_identity(value, source)
                    && let Some(parent) = parent =>
                {
                    let module = match parent {
                        ModulePosition::Main => report.main_module.as_mut(),
                        ModulePosition::Dependency(index) => report.dependencies.get_mut(index),
                    };
                    if let Some(module) = module {
                        module.replacement = Some(identity);
                        continue;
                    }
                }
                "build" if let Some(setting) = build_setting(value, source) => {
                    report.settings.push(setting);
                    continue;
                }
                _ => {}
            }
        }
        report.skipped_records += 1;
    }
    Ok(())
}

fn text(value: &str, allow_empty: bool) -> bool {
    (allow_empty || !value.is_empty()) && !value.chars().any(char::is_control)
}

fn module_identity(record: &str, source: Span) -> Option<GoModuleIdentity> {
    let mut fields = record.split('\t');
    let path = fields.next().filter(|path| text(path, false))?;
    let version = fields.next().filter(|version| text(version, true))?;
    let checksum = fields.next();
    if fields.next().is_some() || checksum.is_some_and(|sum| !text(sum, true)) {
        return None;
    }
    Some(GoModuleIdentity {
        path: path.into(),
        version: version.into(),
        checksum: checksum.filter(|sum| !sum.is_empty()).map(str::to_owned),
        source,
    })
}

fn build_setting(record: &str, source: Span) -> Option<GoSetting> {
    let (key, raw) = if matches!(record.as_bytes().first(), Some(b'"' | b'`')) {
        let (key, consumed) = quoted(record)?;
        (key, record.get(consumed..)?.strip_prefix('=')?)
    } else {
        let (key, raw) = record.split_once('=')?;
        if !text(key, false) || key.chars().any(char::is_whitespace) {
            return None;
        }
        (key.into(), raw)
    };
    if key.is_empty() {
        return None;
    }
    let value = if matches!(raw.as_bytes().first(), Some(b'"' | b'`')) {
        let (value, consumed) = quoted(raw)?;
        if consumed != raw.len() {
            return None;
        }
        value
    } else {
        if !text(raw, true) {
            return None;
        }
        raw.into()
    };
    Some(GoSetting { key, value, source })
}

fn quoted(text: &str) -> Option<(String, usize)> {
    let bytes = text.as_bytes();
    if bytes.first() == Some(&b'`') {
        let end = text.get(1..)?.find('`')? + 1;
        return Some((text[1..end].replace('\r', ""), end + 1));
    }
    let mut value = Vec::new();
    let mut index = 1;
    while let Some(&byte) = bytes.get(index) {
        index += 1;
        match byte {
            b'"' => return Some((String::from_utf8(value).ok()?, index)),
            0..=31 | 127 => return None,
            b'\\' => {
                let escape = *bytes.get(index)?;
                index += 1;
                match escape {
                    b'a' => value.push(7),
                    b'b' => value.push(8),
                    b'f' => value.push(12),
                    b'n' => value.push(10),
                    b'r' => value.push(13),
                    b't' => value.push(9),
                    b'v' => value.push(11),
                    b'\\' | b'"' => value.push(escape),
                    b'x' | b'u' | b'U' | b'0'..=b'7' => {
                        let (start, width, base) = match escape {
                            b'x' => (index, 2, 16),
                            b'u' => (index, 4, 16),
                            b'U' => (index, 8, 16),
                            _ => (index - 1, 3, 8),
                        };
                        index = start + width;
                        let digits = text.get(start..index)?;
                        if !digits.bytes().all(|digit| char::from(digit).is_digit(base)) {
                            return None;
                        }
                        let number = u32::from_str_radix(digits, base).ok()?;
                        if matches!(escape, b'u' | b'U') {
                            let mut buffer = [0; 4];
                            value.extend_from_slice(
                                char::from_u32(number)?.encode_utf8(&mut buffer).as_bytes(),
                            );
                        } else {
                            value.push(u8::try_from(number).ok()?);
                        }
                    }
                    _ => return None,
                }
            }
            _ => value.push(byte),
        }
    }
    None
}
