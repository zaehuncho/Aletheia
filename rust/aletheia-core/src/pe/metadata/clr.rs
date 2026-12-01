use super::{Cancellation, Cancelled, Image, Span};
use crate::pe::{u16_le, u32_le};
use serde::{Deserialize, Serialize};

mod exceptions;
mod listing;
mod tables;
mod view;

pub(crate) use view::{CodedIndex, MetadataView, UserString, ViewError};

const HEADER_BYTES: usize = 72;
const MAX_METADATA_BYTES: usize = 64 * 1024 * 1024;
const MAX_STREAMS: usize = 32;
const MAX_LABEL: usize = 256;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClrReport {
    pub header: ClrHeader,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<ClrMetadata>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClrHeader {
    pub source: Span,
    pub runtime_version: [u16; 2],
    pub flags: u32,
    pub entry: ClrEntry,
    pub metadata_rva: u32,
    pub metadata_size: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resources: Option<Span>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strong_name_signature: Option<Span>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vtable_fixups: Option<Span>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub export_address_table_jumps: Option<Span>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub managed_native_header: Option<Span>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ClrEntry {
    None,
    MetadataToken { token: u32 },
    NativeRva { rva: u32 },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClrMetadata {
    pub source: Span,
    pub root: Span,
    pub version: String,
    pub streams: Vec<ClrStream>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tables: Vec<ClrTable>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module: Option<ClrModule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assembly: Option<ClrAssembly>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assembly_references: Vec<ClrAssemblyReference>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pinvoke_imports: Vec<ClrPInvokeImport>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub manifest_resources: Vec<ClrManifestResource>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub types: Vec<ClrType>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<ClrMethod>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClrStream {
    pub name: String,
    pub header: Span,
    pub size: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<Span>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClrTable {
    pub id: u8,
    pub name: String,
    pub rows: u32,
    pub row_bytes: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<Span>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClrName {
    pub text: String,
    pub source: Span,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClrModule {
    pub source: Span,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<ClrName>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mvid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mvid_source: Option<Span>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClrAssembly {
    pub source: Span,
    pub version: [u16; 4],
    pub flags: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<ClrName>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub culture: Option<ClrName>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClrAssemblyReference {
    pub token: u32,
    pub source: Span,
    pub version: [u16; 4],
    pub flags: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<ClrName>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub culture: Option<ClrName>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key_or_token: Option<Span>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash_value: Option<Span>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClrPInvokeImport {
    pub token: u32,
    pub source: Span,
    pub flags: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<ClrPInvokeTarget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module: Option<ClrPInvokeTarget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub import_name: Option<ClrName>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClrPInvokeTarget {
    pub token: u32,
    pub source: Span,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<ClrName>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClrManifestResource {
    pub token: u32,
    pub source: Span,
    pub offset: u32,
    pub flags: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<ClrName>,
    pub storage: ClrResourceStorage,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ClrResourceStorage {
    Embedded {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        length_prefix: Option<Span>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        declared_bytes: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        payload: Option<Span>,
    },
    External {
        token: u32,
        source: Span,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<ClrName>,
    },
    Invalid {
        coded_index: u32,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClrType {
    pub token: u32,
    pub source: Span,
    pub flags: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<ClrName>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<ClrName>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qualified_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enclosing_type: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClrMethod {
    pub token: u32,
    pub source: Span,
    pub rva: u32,
    pub flags: u16,
    pub implementation_flags: u16,
    pub kind: ClrMethodKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<ClrName>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declaring_type: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<Span>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub il: Option<IlBody>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClrMethodKind {
    Il,
    Native,
    OptimizedIl,
    Runtime,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IlBody {
    pub header: Span,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<Span>,
    pub code_size: u32,
    pub max_stack: u16,
    pub init_locals: bool,
    pub local_signature_token: u32,
    pub more_sections: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exception_clauses: Vec<IlExceptionClause>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exception_sections_complete: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IlExceptionClause {
    pub source: Span,
    pub try_block: Span,
    pub handler: Span,
    #[serde(flatten)]
    pub kind: IlExceptionKind,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IlExceptionKind {
    Catch { type_token: u32, type_source: Span },
    Filter { filter: Span },
    Finally,
    Fault,
}

#[derive(Clone, Copy)]
struct Region<'a> {
    data: &'a [u8],
    span: Span,
}

impl<'a> Region<'a> {
    fn part(self, offset: usize, size: usize) -> Option<Self> {
        if size == 0 {
            return None;
        }
        Some(Self {
            data: self.data.get(offset..offset.checked_add(size)?)?,
            span: Span {
                rva: Some(self.span.rva?.checked_add(u32::try_from(offset).ok()?)?),
                file_offset: self.span.file_offset.checked_add(offset)?,
                size,
            },
        })
    }
}

pub(super) fn read(
    image: &Image<'_>,
    warnings: &mut Vec<String>,
    cancel: Cancellation<'_>,
) -> Result<Option<ClrReport>, Cancelled> {
    cancel.check()?;
    let Some((data, directory)) = image.directory_data(14, HEADER_BYTES, warnings) else {
        return Ok(None);
    };
    let header_size = u32_le(data, 0) as usize;
    if !(HEADER_BYTES..=data.len()).contains(&header_size) {
        warnings.push("CLR header has an invalid declared size.".into());
        return Ok(None);
    }
    let header_span = Region {
        data,
        span: directory,
    }
    .part(0, header_size)
    .expect("valid CLR header span")
    .span;
    let metadata_rva = u32_le(data, 8);
    let metadata_size = u32_le(data, 12);
    let flags = u32_le(data, 16);
    let entry = match u32_le(data, 20) {
        0 => ClrEntry::None,
        rva if flags & 0x10 != 0 => ClrEntry::NativeRva { rva },
        token => ClrEntry::MetadataToken { token },
    };
    let mut extra = |offset, name| {
        let rva = u32_le(data, offset);
        let size = u32_le(data, offset + 4);
        let span = image.span(rva, size as usize);
        if (rva != 0 || size != 0) && span.is_none() {
            warnings.push(format!(
                "CLR {name} has invalid bounds or ambiguous file backing."
            ));
        }
        span
    };
    let mut report = ClrReport {
        header: ClrHeader {
            source: header_span,
            runtime_version: [u16_le(data, 4), u16_le(data, 6)],
            flags,
            entry,
            metadata_rva,
            metadata_size,
            resources: extra(24, "resources"),
            strong_name_signature: extra(32, "strong-name signature"),
            vtable_fixups: extra(48, "vtable fixups"),
            export_address_table_jumps: extra(56, "export address table jumps"),
            managed_native_header: extra(64, "managed native header"),
        },
        metadata: None,
    };
    if metadata_size as usize > MAX_METADATA_BYTES {
        warnings.push("CLR metadata exceeds the 64 MiB inspection budget.".into());
        return Ok(Some(report));
    }
    let Some((data, span)) = image.read(metadata_rva, metadata_size as usize) else {
        warnings.push("CLR metadata has invalid bounds or ambiguous file backing.".into());
        return Ok(Some(report));
    };
    if span.file_offset < header_span.file_offset + header_span.size
        && header_span.file_offset < span.file_offset + span.size
    {
        warnings.push("CLR metadata overlaps its CLI header.".into());
        return Ok(Some(report));
    }
    let region = Region { data, span };
    match root(region) {
        Ok(mut metadata) => {
            let resources = report.header.resources.and_then(|span| {
                let (data, span) = image.read(span.rva?, span.size)?;
                Some(Region { data, span })
            });
            listing::read(image, region, resources, &mut metadata, warnings, cancel)?;
            report.metadata = Some(metadata);
        }
        Err(reason) => warnings.push(format!("CLR metadata root is invalid: {reason}.")),
    }
    Ok(Some(report))
}

fn root(region: Region<'_>) -> Result<ClrMetadata, &'static str> {
    let data = region.data;
    let header = data.get(..16).ok_or("truncated header")?;
    if &header[..4] != b"BSJB" {
        return Err("missing BSJB signature");
    }
    let version_size = u32_le(header, 12) as usize;
    if !(1..=MAX_LABEL).contains(&version_size) {
        return Err("invalid version string size");
    }
    let version_bytes = data
        .get(16..16 + version_size)
        .ok_or("truncated version string")?;
    let version = label(version_bytes).ok_or("invalid version string")?;
    let flags = 16 + version_size.next_multiple_of(4);
    let header = data.get(flags..flags + 4).ok_or("truncated stream count")?;
    let count = usize::from(u16_le(header, 2));
    if count > MAX_STREAMS {
        return Err("stream count exceeds the 32-stream budget");
    }
    let mut cursor = flags + 4;
    let mut streams = Vec::with_capacity(count);
    let mut spans = Vec::with_capacity(count);
    for _ in 0..count {
        let head = data
            .get(cursor..cursor + 8)
            .ok_or("truncated stream header")?;
        let offset = u32_le(head, 0) as usize;
        let size = u32_le(head, 4);
        let start = cursor + 8;
        let name = label(&data[start..data.len().min(start + 32)]).ok_or("invalid stream name")?;
        if name.is_empty()
            || !name.is_ascii()
            || streams.iter().any(|stream: &ClrStream| stream.name == name)
        {
            return Err("empty, non-ASCII, or duplicate stream name");
        }
        let head_size = 8 + (name.len() + 1).next_multiple_of(4);
        let header = region
            .part(cursor, head_size)
            .ok_or("truncated stream name padding")?
            .span;
        let end = offset
            .checked_add(size as usize)
            .filter(|&end| end <= data.len())
            .ok_or("stream exceeds metadata bounds")?;
        let source = if size == 0 {
            None
        } else {
            spans.push((offset, end));
            Some(
                region
                    .part(offset, size as usize)
                    .ok_or("invalid stream location")?
                    .span,
            )
        };
        streams.push(ClrStream {
            name: name.into(),
            header,
            size,
            source,
        });
        cursor += head_size;
    }
    spans.sort_unstable();
    let mut previous = cursor;
    for (start, end) in spans {
        if start < previous {
            return Err("overlapping stream data or metadata headers");
        }
        previous = end;
    }
    Ok(ClrMetadata {
        source: region.span,
        root: region
            .part(0, cursor)
            .expect("validated CLR metadata root")
            .span,
        version: version.into(),
        streams,
        tables: Vec::new(),
        module: None,
        assembly: None,
        assembly_references: Vec::new(),
        pinvoke_imports: Vec::new(),
        manifest_resources: Vec::new(),
        types: Vec::new(),
        methods: Vec::new(),
    })
}

fn label(bytes: &[u8]) -> Option<&str> {
    let end = bytes.iter().position(|&byte| byte == 0)?;
    let text = std::str::from_utf8(&bytes[..end]).ok()?;
    (!text.chars().any(char::is_control)).then_some(text)
}
