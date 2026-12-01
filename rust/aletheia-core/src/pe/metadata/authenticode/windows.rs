use super::{
    Cancellation, Cancelled, Certificate, CertificateRecord, DigestCheck, DigestStatus,
    MAX_PKCS_BYTES, Signer,
};
use sha2::{Digest, Sha256};
use std::ffi::c_void;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Security::Cryptography::*;

const ENCODING: u32 = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
const SIGNED_DATA_OID: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 7, 2];
const INDIRECT_DATA_OID: &[u8] = b"1.3.6.1.4.1.311.2.1.4\0";
const PE_IMAGE_DATA_OID: &[u8] = &[0x2b, 6, 1, 4, 1, 0x82, 0x37, 2, 1, 0x0f];
const MAX_CERTIFICATES: u32 = 64;
const MAX_SIGNERS: u32 = 16;

pub(super) fn populate(
    record: &mut CertificateRecord,
    bytes: &[u8],
    chunks: Option<[&[u8]; 3]>,
    warnings: &mut Vec<String>,
    cancel: Cancellation<'_>,
) -> Result<(), Cancelled> {
    let offset = record.source.file_offset;
    if bytes.len() > MAX_PKCS_BYTES {
        warnings.push(format!(
            "Authenticode payload at {offset:#x} exceeded the 4 MiB decode budget."
        ));
        return Ok(());
    }
    let Some(message) = Message::decode(bytes) else {
        warnings.push(format!(
            "Invalid Authenticode signed-data envelope at {offset:#x}."
        ));
        return Ok(());
    };
    if message
        .blob(CMSG_INNER_CONTENT_TYPE_PARAM, 0, 128)
        .as_deref()
        != Some(INDIRECT_DATA_OID)
    {
        warnings.push(format!(
            "Signed data at {offset:#x} has an unsupported content type."
        ));
        return Ok(());
    }

    if let Some(content) = message.blob(CMSG_CONTENT_PARAM, 0, MAX_PKCS_BYTES)
        && let Some((algorithm, expected)) = read_indirect_data(&content)
    {
        record.digest = Some(compare_digest(algorithm, expected, chunks, cancel)?);
    } else {
        warnings.push(format!(
            "Authenticode indirect data at {offset:#x} has no readable PE image digest."
        ));
    }

    let mut contexts = Vec::new();
    let cert_count = message.count(CMSG_CERT_COUNT_PARAM).unwrap_or(0);
    if cert_count > MAX_CERTIFICATES {
        warnings.push(format!("Authenticode certificates at {offset:#x} reached the {MAX_CERTIFICATES}-certificate budget."));
    }
    for index in 0..cert_count.min(MAX_CERTIFICATES) {
        cancel.check()?;
        if let Some(cert) = message
            .blob(CMSG_CERT_PARAM, index, MAX_PKCS_BYTES)
            .and_then(|bytes| CertContext::decode(&bytes))
        {
            contexts.push(cert);
        } else {
            warnings.push(format!(
                "Embedded certificate {index} at {offset:#x} could not be decoded."
            ));
        }
    }
    for (index, certificate) in contexts.iter().enumerate() {
        cancel.check()?;
        let self_issued = certificate.issuer_name_matches(certificate);
        let issuer_candidates = contexts
            .iter()
            .enumerate()
            .filter_map(|(other, issuer)| {
                (other != index && certificate.issuer_name_matches(issuer)).then_some(other)
            })
            .collect();
        record.certificates.push(Certificate {
            subject: certificate.name(0),
            issuer: certificate.name(CERT_NAME_ISSUER_FLAG),
            sha256: certificate.sha256().unwrap_or_default(),
            self_issued,
            issuer_candidates,
        });
    }
    let signer_count = message.count(CMSG_SIGNER_COUNT_PARAM).unwrap_or(0);
    if signer_count > MAX_SIGNERS {
        warnings.push(format!(
            "Authenticode signers at {offset:#x} reached the {MAX_SIGNERS}-signer budget."
        ));
    }
    let store = message.store();
    for index in 0..signer_count.min(MAX_SIGNERS) {
        cancel.check()?;
        let certificate_index = store
            .as_ref()
            .and_then(|store| store.signer(&message, index))
            .and_then(|signer| signer.sha256())
            .and_then(|sha256| {
                record
                    .certificates
                    .iter()
                    .position(|cert| cert.sha256 == sha256)
            });
        if certificate_index.is_none() {
            warnings.push(format!(
                "Signer {index} at {offset:#x} has no identified embedded certificate."
            ));
        }
        let embedded_issuer_path = issuer_path(certificate_index, &record.certificates);
        record.signers.push(Signer {
            index,
            certificate_index,
            embedded_issuer_path,
        });
    }
    Ok(())
}

fn issuer_path(mut index: Option<usize>, certificates: &[Certificate]) -> Vec<usize> {
    let mut path = Vec::new();
    while let Some(current) = index {
        if path.contains(&current) {
            break;
        }
        path.push(current);
        let certificate = &certificates[current];
        index = match certificate.issuer_candidates.as_slice() {
            [issuer] if !certificate.self_issued => Some(*issuer),
            _ => None,
        };
    }
    path
}

struct Message(*mut c_void);

impl Message {
    fn decode(bytes: &[u8]) -> Option<Self> {
        let mut trailing = bytes;
        let mut envelope = take_der(&mut trailing, 0x30)?;
        if take_der(&mut envelope, 0x06)? != SIGNED_DATA_OID
            || trailing.iter().any(|&byte| byte != 0)
        {
            return None;
        }
        let encoded = &bytes[..bytes.len() - trailing.len()];
        // Decode from the pinned byte slice. The provider receives no sample path.
        let handle = unsafe { CryptMsgOpenToDecode(ENCODING, 0, 0, 0, null(), null()) };
        if handle.is_null() {
            return None;
        }
        let message = Self(handle);
        let decoded =
            unsafe { CryptMsgUpdate(message.0, encoded.as_ptr(), encoded.len() as u32, 1) };
        (decoded != 0).then_some(message)
    }

    fn count(&self, param: u32) -> Option<u32> {
        let mut count = 0_u32;
        let mut length = size_of::<u32>() as u32;
        let ok = unsafe {
            CryptMsgGetParam(
                self.0,
                param,
                0,
                (&mut count as *mut u32).cast(),
                &mut length,
            )
        };
        (ok != 0 && length as usize == size_of::<u32>()).then_some(count)
    }

    fn size(&self, param: u32, index: u32, limit: usize) -> Option<u32> {
        let mut size = 0;
        let ok = unsafe { CryptMsgGetParam(self.0, param, index, null_mut(), &mut size) };
        (ok != 0 && size != 0 && size as usize <= limit).then_some(size)
    }

    fn blob(&self, param: u32, index: u32, limit: usize) -> Option<Vec<u8>> {
        let mut length = self.size(param, index, limit)?;
        let mut bytes = vec![0; length as usize];
        let ok = unsafe {
            CryptMsgGetParam(self.0, param, index, bytes.as_mut_ptr().cast(), &mut length)
        };
        if ok == 0 || length as usize > bytes.len() {
            return None;
        }
        bytes.truncate(length as usize);
        Some(bytes)
    }

    fn store(&self) -> Option<MessageStore> {
        let handle =
            unsafe { CertOpenStore(CERT_STORE_PROV_MSG, 0, 0, CERT_STORE_READONLY_FLAG, self.0) };
        (!handle.is_null()).then(|| MessageStore(handle))
    }
}

impl Drop for Message {
    fn drop(&mut self) {
        unsafe { CryptMsgClose(self.0) };
    }
}

struct MessageStore(HCERTSTORE);

impl MessageStore {
    fn signer(&self, message: &Message, index: u32) -> Option<CertContext> {
        let mut size = message.size(CMSG_SIGNER_CERT_ID_PARAM, index, 64 * 1024)?;
        let mut aligned = vec![0_usize; (size as usize).div_ceil(size_of::<usize>())];
        // CERT_ID references supplemental data in this same aligned buffer.
        let address = aligned.as_mut_ptr().cast();
        let ok = unsafe {
            CryptMsgGetParam(
                message.0,
                CMSG_SIGNER_CERT_ID_PARAM,
                index,
                address,
                &mut size,
            )
        };
        if ok == 0
            || !(size_of::<CERT_ID>()..=aligned.len() * size_of::<usize>())
                .contains(&(size as usize))
        {
            return None;
        }
        let context = unsafe {
            CertFindCertificateInStore(self.0, ENCODING, 0, CERT_FIND_CERT_ID, address, null())
        };
        (!context.is_null()).then(|| CertContext(context))
    }
}

impl Drop for MessageStore {
    fn drop(&mut self) {
        unsafe { CertCloseStore(self.0, 0) };
    }
}

struct CertContext(*const CERT_CONTEXT);

impl CertContext {
    fn decode(bytes: &[u8]) -> Option<Self> {
        let context = unsafe {
            CertCreateCertificateContext(X509_ASN_ENCODING, bytes.as_ptr(), bytes.len() as u32)
        };
        (!context.is_null()).then(|| Self(context))
    }

    fn name(&self, flags: u32) -> String {
        let mut name = [0_u16; 1024];
        let length = unsafe {
            CertGetNameStringW(
                self.0,
                CERT_NAME_SIMPLE_DISPLAY_TYPE,
                flags,
                null(),
                name.as_mut_ptr(),
                name.len() as u32,
            )
        };
        let end = (length as usize).saturating_sub(1).min(name.len() - 1);
        String::from_utf16_lossy(&name[..end])
    }

    fn issuer_name_matches(&self, issuer: &Self) -> bool {
        // Both decoded contexts own these names until they are released.
        let (Some(certificate), Some(issuer)) =
            (unsafe { ((*self.0).pCertInfo.as_ref(), (*issuer.0).pCertInfo.as_ref()) })
        else {
            return false;
        };
        unsafe {
            CertCompareCertificateName(X509_ASN_ENCODING, &certificate.Issuer, &issuer.Subject) != 0
        }
    }

    fn sha256(&self) -> Option<String> {
        let context = unsafe { &*self.0 };
        let size = context.cbCertEncoded as usize;
        if context.pbCertEncoded.is_null() || size == 0 || size > MAX_PKCS_BYTES {
            return None;
        }
        let encoded = unsafe { std::slice::from_raw_parts(context.pbCertEncoded, size) };
        Some(format!("{:x}", Sha256::digest(encoded)))
    }
}

impl Drop for CertContext {
    fn drop(&mut self) {
        unsafe { CertFreeCertificateContext(self.0) };
    }
}

fn take_der<'a>(input: &mut &'a [u8], tag: u8) -> Option<&'a [u8]> {
    let (&actual, tail) = input.split_first()?;
    let (&first, tail) = tail.split_first()?;
    if actual != tag {
        return None;
    }
    let (length, body) = if first < 128 {
        (usize::from(first), tail)
    } else {
        let size = usize::from(first & 0x7f);
        if !(1..=4).contains(&size) {
            return None;
        }
        let (length, body) = tail.split_at_checked(size)?;
        let value = length
            .iter()
            .fold(0_usize, |value, &byte| value * 256 + usize::from(byte));
        if length[0] == 0 || value < 128 {
            return None;
        }
        (value, body)
    };
    let (value, remainder) = body.split_at_checked(length)?;
    *input = remainder;
    Some(value)
}

fn read_indirect_data(mut input: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut sequence = take_der(&mut input, 0x30)?;
    if !input.is_empty() {
        return None;
    }
    let mut object = take_der(&mut sequence, 0x30)?;
    if take_der(&mut object, 0x06)? != PE_IMAGE_DATA_OID {
        return None;
    }
    let mut digest = take_der(&mut sequence, 0x30)?;
    let mut algorithm = take_der(&mut digest, 0x30)?;
    let oid = take_der(&mut algorithm, 0x06)?;
    let data = take_der(&mut digest, 0x04)?;
    (sequence.is_empty()
        && digest.is_empty()
        && matches!(algorithm, [] | [0x05, 0])
        && (1..=128).contains(&data.len())
        && (1..=32).contains(&oid.len()))
    .then_some((oid, data))
}

fn compare_digest(
    oid: &[u8],
    expected: &[u8],
    chunks: Option<[&[u8]; 3]>,
    cancel: Cancellation<'_>,
) -> Result<DigestCheck, Cancelled> {
    let algorithm = match oid {
        [0x2b, 0x0e, 0x03, 0x02, 0x1a] => Some(("SHA-1", BCRYPT_SHA1_ALG_HANDLE, 20)),
        [0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 1] => Some(("SHA-256", BCRYPT_SHA256_ALG_HANDLE, 32)),
        [0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 2] => Some(("SHA-384", BCRYPT_SHA384_ALG_HANDLE, 48)),
        [0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 3] => Some(("SHA-512", BCRYPT_SHA512_ALG_HANDLE, 64)),
        _ => None,
    };
    let mut check = DigestCheck {
        algorithm: algorithm.map_or_else(
            || format!("OID bytes {}", hex(oid)),
            |(name, _, _)| name.into(),
        ),
        expected: hex(expected),
        computed: None,
        status: DigestStatus::UnsupportedAlgorithm,
    };
    if let Some((_, algorithm, size)) = algorithm {
        check.status = match chunks {
            None => DigestStatus::UnsupportedLayout,
            Some(chunks) if expected.len() == size => {
                if let Some(computed) = hash_image(algorithm, size, chunks, cancel)? {
                    check.computed = Some(hex(&computed));
                    if computed == expected {
                        DigestStatus::Match
                    } else {
                        DigestStatus::Mismatch
                    }
                } else {
                    DigestStatus::Unavailable
                }
            }
            Some(_) => DigestStatus::Unavailable,
        };
    }
    Ok(check)
}

struct ImageHash(BCRYPT_HASH_HANDLE);

impl Drop for ImageHash {
    fn drop(&mut self) {
        unsafe { BCryptDestroyHash(self.0) };
    }
}

fn hash_image(
    algorithm: BCRYPT_ALG_HANDLE,
    size: usize,
    spans: [&[u8]; 3],
    cancel: Cancellation<'_>,
) -> Result<Option<Vec<u8>>, Cancelled> {
    let mut handle = null_mut();
    let status = unsafe { BCryptCreateHash(algorithm, &mut handle, null_mut(), 0, null(), 0, 0) };
    if status < 0 || handle.is_null() {
        return Ok(None);
    }
    let hash = ImageHash(handle);
    for chunk in spans.into_iter().flat_map(|span| span.chunks(64 * 1024)) {
        cancel.check()?;
        if unsafe { BCryptHashData(hash.0, chunk.as_ptr(), chunk.len() as u32, 0) } < 0 {
            return Ok(None);
        }
    }
    let mut output = vec![0; size];
    let status = unsafe { BCryptFinishHash(hash.0, output.as_mut_ptr(), size as u32, 0) };
    Ok((status >= 0).then_some(output))
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(&mut out, "{byte:02x}").expect("writing to a String cannot fail");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_comparison_reports_match_mismatch_and_unavailable_input() {
        static SHA256_OID: &[u8] = &[0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 1];
        let expected = Sha256::digest(b"abc");
        let check =
            |chunks| compare_digest(SHA256_OID, &expected, chunks, Cancellation::NEVER).unwrap();
        assert_eq!(check(Some([b"a", b"b", b"c"])).status, DigestStatus::Match);
        assert_eq!(
            check(Some([b"a", b"x", b"c"])).status,
            DigestStatus::Mismatch
        );
        assert_eq!(check(None).status, DigestStatus::UnsupportedLayout);
    }
}
