use super::{Cancellation, Cancelled, Image, Span};
use crate::pe::{u16_le, u32_le};
use quick_xml::{
    NsReader,
    events::{BytesStart, Event},
    name::{Namespace, ResolveResult},
};
use serde::{Deserialize, Serialize};
use std::ops::Range;

mod version;
pub use version::{FixedVersion, Version, VersionString, VersionTranslation};

const DIRECTORY_BIT: u32 = 1 << 31;
const MAX_DEPTH: usize = 8;
const MAX_ENTRIES: usize = 4096;
const MAX_NAME_UNITS: usize = 128;
const MAX_DECODE_BYTES: usize = 64 * 1024;
const MAX_DECODE_TOTAL: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ResourceKey {
    Id(u32),
    Name(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resource {
    pub path: Vec<ResourceKey>,
    pub entry: Span,
    pub data_entry: Span,
    pub data_rva: u32,
    pub size: usize,
    pub code_page: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<Span>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest: Option<Manifest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<Version>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub encoding: ManifestEncoding,
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_execution: Option<RequestedExecution>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestedExecution {
    pub level: ExecutionLevel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ui_access: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ExecutionLevel {
    AsInvoker,
    HighestAvailable,
    RequireAdministrator,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManifestEncoding {
    Utf8,
    Utf16Le,
    Utf16Be,
}

pub(super) fn read(
    image: &Image<'_>,
    warnings: &mut Vec<String>,
    cancel: Cancellation<'_>,
) -> Result<Vec<Resource>, Cancelled> {
    let Some((directory, source)) = image.directory_data(2, 16, warnings) else {
        return Ok(Vec::new());
    };
    let mut walk = Walk {
        image,
        directory,
        source,
        cancel,
        remaining: MAX_ENTRIES,
        decode_bytes: MAX_DECODE_TOTAL,
        resources: Vec::new(),
        malformed: 0,
        unbacked: 0,
        invalid_payload: 0,
        limited_payload: 0,
        max_depth: false,
    };
    walk.directory(0, &mut Vec::new(), &mut Vec::new())?;
    if walk.remaining == 0 {
        warnings.push(format!(
            "Resource tree scan reached its {MAX_ENTRIES}-entry budget."
        ));
    }
    if walk.max_depth {
        warnings.push(format!(
            "Resource tree branches exceeded the {MAX_DEPTH}-level limit."
        ));
    }
    for (count, reason) in [
        (walk.malformed, "cyclic or malformed table entries"),
        (walk.unbacked, "unbacked payloads"),
        (
            walk.invalid_payload,
            "malformed manifest or version payloads",
        ),
        (
            walk.limited_payload,
            "manifest or version payloads exceeding decode limits",
        ),
    ] {
        if count != 0 {
            warnings.push(format!("Resource scan found {count} {reason}."));
        }
    }
    Ok(walk.resources)
}

struct Walk<'a, 'image, 'cancel> {
    image: &'a Image<'image>,
    directory: &'image [u8],
    source: Span,
    cancel: Cancellation<'cancel>,
    remaining: usize,
    decode_bytes: usize,
    malformed: usize,
    unbacked: usize,
    invalid_payload: usize,
    limited_payload: usize,
    max_depth: bool,
    resources: Vec<Resource>,
}

impl Walk<'_, '_, '_> {
    fn directory(
        &mut self,
        offset: usize,
        path: &mut Vec<ResourceKey>,
        ancestors: &mut Vec<usize>,
    ) -> Result<(), Cancelled> {
        self.cancel.check()?;
        if ancestors.len() == MAX_DEPTH {
            self.max_depth = true;
            return Ok(());
        }
        if !offset.is_multiple_of(4) || ancestors.contains(&offset) {
            self.malformed += 1;
            return Ok(());
        }
        let Some(header) = self.directory.get(offset..offset + 16) else {
            self.malformed += 1;
            return Ok(());
        };
        let names = usize::from(u16_le(header, 12));
        let count = names + usize::from(u16_le(header, 14));
        ancestors.push(offset);
        for index in 0..count {
            self.cancel.check()?;
            if self.remaining == 0 {
                break;
            }
            self.remaining -= 1;
            let entry = offset + 16 + index * 8;
            let Some(bytes) = self.directory.get(entry..entry + 8) else {
                self.malformed += 1;
                break;
            };
            let label = u32_le(bytes, 0);
            let next = u32_le(bytes, 4);
            let Some(key) = self.key(label, index < names) else {
                self.malformed += 1;
                continue;
            };
            path.push(key);
            let offset = (next & !DIRECTORY_BIT) as usize;
            if next & DIRECTORY_BIT != 0 {
                self.directory(offset, path, ancestors)?;
            } else {
                self.leaf(offset, entry, path);
            }
            path.pop();
        }
        ancestors.pop();
        Ok(())
    }

    fn key(&self, value: u32, is_named: bool) -> Option<ResourceKey> {
        if is_named != (value & DIRECTORY_BIT != 0) {
            return None;
        }
        if !is_named {
            return Some(ResourceKey::Id(value));
        }
        let start = (value & !DIRECTORY_BIT) as usize;
        if !start.is_multiple_of(2) {
            return None;
        }
        let count = usize::from(u16_le(self.directory.get(start..start + 2)?, 0));
        if !(1..=MAX_NAME_UNITS).contains(&count) {
            return None;
        }
        let value = utf16(self.directory.get(start + 2..start + 2 + count * 2)?, false)?;
        Some(ResourceKey::Name(value))
    }

    fn leaf(&mut self, offset: usize, entry: usize, path: &[ResourceKey]) {
        let Some(data) = self
            .directory
            .get(offset..offset + 16)
            .filter(|_| offset.is_multiple_of(4))
        else {
            self.malformed += 1;
            return;
        };
        let data_rva = u32_le(data, 0);
        let size = u32_le(data, 4) as usize;
        let payload = self.image.span(data_rva, size);
        if size != 0 && payload.is_none() {
            self.unbacked += 1;
        }
        let mut resource = Resource {
            path: path.to_vec(),
            entry: child_span(self.source, entry..entry + 8),
            data_entry: child_span(self.source, offset..offset + 16),
            data_rva,
            size,
            code_page: u32_le(data, 8),
            payload,
            manifest: None,
            version: None,
        };
        if let Some(payload) = payload {
            self.decode(&mut resource, payload);
        }
        self.resources.push(resource);
    }

    fn decode(&mut self, resource: &mut Resource, span: Span) {
        let Some(ResourceKey::Id(kind @ (16 | 24))) = resource.path.first() else {
            return;
        };
        if span.size > MAX_DECODE_BYTES || span.size > self.decode_bytes {
            self.limited_payload += 1;
            return;
        }
        self.decode_bytes -= span.size;
        let data = &self.image.bytes[span.file_offset..span.file_offset + span.size];
        let valid = if *kind == 24 {
            resource.manifest = manifest(data);
            resource.manifest.is_some()
        } else {
            let (version, valid) = version::read(data, span);
            resource.version = version;
            valid
        };
        if !valid {
            self.invalid_payload += 1;
        }
    }
}

fn child_span(source: Span, range: Range<usize>) -> Span {
    Span {
        rva: source
            .rva
            .and_then(|rva| rva.checked_add(range.start as u32)),
        file_offset: source.file_offset + range.start,
        size: range.len(),
    }
}

fn utf16(bytes: &[u8], big_endian: bool) -> Option<String> {
    let (units, remainder) = bytes.as_chunks::<2>();
    if !remainder.is_empty() {
        return None;
    }
    let units = units
        .iter()
        .map(|&unit| {
            if big_endian {
                u16::from_be_bytes(unit)
            } else {
                u16::from_le_bytes(unit)
            }
        })
        .collect::<Vec<_>>();
    String::from_utf16(&units).ok()
}

fn manifest(bytes: &[u8]) -> Option<Manifest> {
    let (encoding, text) = if let Some(data) = bytes.strip_prefix(&[0xff, 0xfe]) {
        (ManifestEncoding::Utf16Le, utf16(data, false)?)
    } else if let Some(data) = bytes.strip_prefix(&[0xfe, 0xff]) {
        (ManifestEncoding::Utf16Be, utf16(data, true)?)
    } else if bytes.starts_with(b"<\0") {
        (ManifestEncoding::Utf16Le, utf16(bytes, false)?)
    } else if bytes.starts_with(b"\0<") {
        (ManifestEncoding::Utf16Be, utf16(bytes, true)?)
    } else {
        let bytes = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes);
        (
            ManifestEncoding::Utf8,
            std::str::from_utf8(bytes).ok()?.to_owned(),
        )
    };
    let text = text.trim_end_matches('\0');
    if !text.trim_start().starts_with('<') || text.contains('\0') {
        return None;
    }
    Some(Manifest {
        encoding,
        text: text.to_owned(),
        requested_execution: requested_execution(text),
    })
}

fn requested_execution(text: &str) -> Option<RequestedExecution> {
    const ASM_V1: &[u8] = b"urn:schemas-microsoft-com:asm.v1";
    const ASM_V2: &[u8] = b"urn:schemas-microsoft-com:asm.v2";
    const ASM_V3: &[u8] = b"urn:schemas-microsoft-com:asm.v3";
    let mut reader = NsReader::from_str(text);
    let mut path = Vec::new();
    let mut result = None;
    loop {
        let (namespace, event) = reader.read_resolved_event().ok()?;
        let entered = matches!(event, Event::Start(_));
        match event {
            Event::Start(element) | Event::Empty(element) => {
                let uri = match namespace {
                    ResolveResult::Bound(Namespace(uri)) => uri,
                    _ => b"",
                };
                let tag = match (uri, element.local_name().as_ref()) {
                    (ASM_V1, b"assembly") => 1,
                    (ASM_V2 | ASM_V3, b"trustInfo") => 2,
                    (ASM_V2 | ASM_V3, b"security") => 3,
                    (ASM_V3, b"requestedPrivileges") => 4,
                    (ASM_V3, b"requestedExecutionLevel") => 5,
                    _ => 0,
                };
                if tag == 5 && path == [1, 2, 3, 4] {
                    if result.is_some() {
                        return None;
                    }
                    result = Some(execution_attributes(&element)?);
                }
                if entered {
                    if path.len() >= 64 {
                        return None;
                    }
                    path.push(tag);
                }
            }
            Event::End(_) => {
                path.pop()?;
            }
            Event::DocType(_) => return None,
            Event::Eof => return path.is_empty().then_some(result).flatten(),
            _ => {}
        }
    }
}

fn execution_attributes(element: &BytesStart<'_>) -> Option<RequestedExecution> {
    let mut level = None;
    let mut ui_access = None;
    for attribute in element.attributes() {
        let attribute = attribute.ok()?;
        match (attribute.key.as_ref(), attribute.value.as_ref()) {
            (b"level", b"asInvoker") => level = Some(ExecutionLevel::AsInvoker),
            (b"level", b"highestAvailable") => level = Some(ExecutionLevel::HighestAvailable),
            (b"level", b"requireAdministrator") => {
                level = Some(ExecutionLevel::RequireAdministrator)
            }
            (b"uiAccess", b"true") => ui_access = Some(true),
            (b"uiAccess", b"false") => ui_access = Some(false),
            (b"uiAccess", _) => return None,
            _ => {}
        }
    }
    Some(RequestedExecution {
        level: level?,
        ui_access,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_extracts_only_namespaced_execution_declarations() {
        let doc = |body: &str| {
            format!(
                r#"<assembly xmlns="urn:schemas-microsoft-com:asm.v1">
            <trustInfo xmlns="urn:schemas-microsoft-com:asm.v2"><security>
            <requestedPrivileges xmlns="urn:schemas-microsoft-com:asm.v3">{body}</requestedPrivileges>
            </security></trustInfo></assembly>"#
            )
        };
        let element = r#"<requestedExecutionLevel level="asInvoker" uiAccess="false"/>"#;
        let result = manifest(doc(element).as_bytes()).unwrap();
        assert_eq!(
            result.requested_execution,
            Some(RequestedExecution {
                level: ExecutionLevel::AsInvoker,
                ui_access: Some(false),
            })
        );
        assert_eq!(
            requested_execution(&doc(&format!("<!-- {element} -->"))),
            None
        );
        assert_eq!(
            requested_execution(&doc(&format!("{element}{element}"))),
            None
        );
        let foreign = r#"<requestedExecutionLevel xmlns="example" level="asInvoker"/>"#;
        assert_eq!(requested_execution(&doc(foreign)), None);
        let dtd = format!("<!DOCTYPE assembly SYSTEM 'unopened.dtd'>{}", doc(element));
        assert_eq!(requested_execution(&dtd), None);
    }
}
