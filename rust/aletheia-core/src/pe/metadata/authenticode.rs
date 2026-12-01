use super::{Cancellation, Cancelled, Image, Span, file_span};
use crate::pe::{u16_le, u32_le};
use serde::{Deserialize, Serialize};

#[cfg(windows)]
mod windows;

const CERT_HEADER_BYTES: usize = 8;
const PKCS_SIGNED_DATA: u16 = 2;
const WIN_CERT_REVISION_2_0: u16 = 0x0200;
const MAX_RECORDS: usize = 16;
const MAX_TABLE_BYTES: usize = 16 * 1024 * 1024;
#[cfg(windows)]
const MAX_PKCS_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Authenticode {
    pub table: Span,
    pub records: Vec<CertificateRecord>,
    pub trust: TrustStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustStatus {
    NotEvaluated,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateRecord {
    pub source: Span,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<Span>,
    pub revision: u16,
    pub certificate_type: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<DigestCheck>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signers: Vec<Signer>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub certificates: Vec<Certificate>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DigestCheck {
    pub algorithm: String,
    pub expected: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub computed: Option<String>,
    pub status: DigestStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DigestStatus {
    Match,
    Mismatch,
    UnsupportedAlgorithm,
    UnsupportedLayout,
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signer {
    pub index: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_index: Option<usize>,
    /// Issuer-name matches among certificates in this message.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub embedded_issuer_path: Vec<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Certificate {
    pub subject: String,
    pub issuer: String,
    pub sha256: String,
    pub self_issued: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub issuer_candidates: Vec<usize>,
}

pub(super) fn read(
    image: &Image<'_>,
    table: Span,
    warnings: &mut Vec<String>,
    cancel: Cancellation<'_>,
) -> Result<Authenticode, Cancelled> {
    let mut report = Authenticode {
        table,
        records: Vec::new(),
        trust: TrustStatus::NotEvaluated,
    };
    if table.size > MAX_TABLE_BYTES {
        warnings.push("Certificate table exceeded the 16 MiB scan budget.".into());
        return Ok(report);
    }
    let end = table.file_offset + table.size;
    #[cfg(windows)]
    let chunks = covered_bytes(image, table);
    let mut offset = table.file_offset;
    while offset < end {
        cancel.check()?;
        if report.records.len() == MAX_RECORDS {
            warnings.push(format!(
                "Certificate table reached the {MAX_RECORDS}-record budget."
            ));
            break;
        }
        let remaining = &image.bytes[offset..end];
        let invalid =
            || format!("Certificate record at file offset {offset:#x} has invalid bounds.");
        if remaining.len() < CERT_HEADER_BYTES {
            warnings.push(invalid());
            break;
        }
        let length = u32_le(remaining, 0) as usize;
        let aligned = length.saturating_add(7) & !7;
        if length < CERT_HEADER_BYTES || aligned > remaining.len() || length > aligned {
            warnings.push(invalid());
            break;
        }
        let mut record = CertificateRecord {
            source: file_span(image.bytes, offset, length).expect("bounded certificate record"),
            payload: file_span(
                image.bytes,
                offset + CERT_HEADER_BYTES,
                length - CERT_HEADER_BYTES,
            ),
            revision: u16_le(remaining, 4),
            certificate_type: u16_le(remaining, 6),
            digest: None,
            signers: Vec::new(),
            certificates: Vec::new(),
        };
        if remaining[length..aligned].iter().any(|&byte| byte != 0) {
            warnings.push(format!(
                "Certificate record at file offset {offset:#x} has nonzero alignment padding."
            ));
        }
        if record.revision == WIN_CERT_REVISION_2_0 && record.certificate_type == PKCS_SIGNED_DATA {
            #[cfg(windows)]
            windows::populate(
                &mut record,
                &remaining[CERT_HEADER_BYTES..length],
                chunks,
                warnings,
                cancel,
            )?;
            #[cfg(not(windows))]
            warnings.push(
                "Embedded Authenticode decoding requires the Windows crypto provider.".into(),
            );
        }
        report.records.push(record);
        offset += aligned;
    }
    Ok(report)
}

/// With contiguous raw sections and an EOF certificate table, Authenticode's
/// section ordering and extra data rule reduce to three checked file ranges.
#[cfg(windows)]
fn covered_bytes<'a>(image: &Image<'a>, table: Span) -> Option<[&'a [u8]; 3]> {
    let raw = image.bytes;
    let optional = (u32_le(raw, 0x3c) as usize).checked_add(24)?;
    let checksum = optional.checked_add(64)?;
    let directory = optional.checked_add(if image.pointer_size == 8 { 112 } else { 96 })? + 4 * 8;
    let headers = image.pe.size_of_headers as usize;
    if directory + 8 > headers
        || headers > table.file_offset
        || table.file_offset.checked_add(table.size)? != raw.len()
    {
        return None;
    }
    let mut sections: Vec<_> = image
        .pe
        .sections
        .iter()
        .filter(|section| section.raw_size != 0)
        .collect();
    sections.sort_unstable_by_key(|section| section.raw_ptr);
    let mut offset = headers;
    for section in sections {
        if section.raw_ptr as usize != offset {
            return None;
        }
        offset = offset.checked_add(section.raw_size as usize)?;
    }
    if offset > table.file_offset {
        return None;
    }
    Some([
        raw.get(..checksum)?,
        raw.get(checksum + 4..directory)?,
        raw.get(directory + 8..table.file_offset)?,
    ])
}
