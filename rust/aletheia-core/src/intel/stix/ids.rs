//! Deterministic STIX identifiers and the JSON text they are computed over.
//!
//! - SCO ids are UUIDv5 under the STIX namespace over the RFC 8785 canonical
//!   form of the object's ID-contributing properties, as STIX 2.1 section 2.9
//!   and the `stix2` library compute them. [`file_id`] is the port of the
//!   desktop `fileId` and applies the `stix2` hash preference (MD5, then
//!   SHA-1, then SHA-256).
//! - SDO and bundle ids are SHA-1 name-based like UUIDv5, under an Aletheia
//!   namespace, over `(type, sample_sha256, kind, value)`, but carry
//!   version-4 bits: STIX 2.1 says SDO ids SHOULD be UUIDv4 and a strict
//!   validator may enforce that. The bytes stay deterministic.
//! - [`write`] serializes [`Json`] either in insertion order with
//!   `JSON.stringify` number and string formatting (note payloads, bundle
//!   bytes) or in RFC 8785 canonical order (id inputs). It is iterative and
//!   stops at a byte limit, so input depth or size cannot exhaust the stack
//!   or memory.
//!
//! One deliberate difference from `JSON.stringify`: an integer above 2^53 is
//! written exactly in insertion order, where JavaScript would already have
//! rounded it to the nearest double. Canonical order rounds it as RFC 8785
//! requires.

use super::{Json, JsonNumber, JsonObject};
use std::cmp::Ordering;

/// STIX 2.1 namespace for deterministic SCO ids (`00abedb4-aa42-466c-9c01-fed23315a9b7`).
pub const SCO_NAMESPACE: [u8; 16] = [
    0x00, 0xab, 0xed, 0xb4, 0xaa, 0x42, 0x46, 0x6c, 0x9c, 0x01, 0xfe, 0xd2, 0x33, 0x15, 0xa9, 0xb7,
];

/// Aletheia namespace for derived SDO and bundle ids (`fc890767-52f3-4aa4-a9a2-3ddd49c0359c`).
pub const DERIVED_NAMESPACE: [u8; 16] = [
    0xfc, 0x89, 0x07, 0x67, 0x52, 0xf3, 0x4a, 0xa4, 0xa9, 0xa2, 0x3d, 0xdd, 0x49, 0xc0, 0x35, 0x9c,
];

/// Largest canonical text an id is computed over. Id inputs are digests and
/// short names, so this only stops a caller that passes a huge value.
pub const MAX_ID_INPUT_BYTES: usize = 64 * 1024;

/// Largest integer magnitude JavaScript represents exactly (2^53).
const EXACT_INTEGER_LIMIT: u64 = 1 << 53;

/// The serialized text would exceed the byte limit given to [`write`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Overflow;

/// The version nibble written into a name-based UUID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UuidVersion {
    /// Version 4 bits over deterministic bytes (SDO and bundle ids).
    Random,
    /// Version 5, SHA-1 name-based (SCO ids).
    NameSha1,
}

/// Key order used by [`write`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Order {
    /// Object keys in insertion order, as `JSON.stringify` writes them.
    Insertion,
    /// Object keys sorted by UTF-16 code units (RFC 8785).
    Canonical,
}

/// SHA-1 of `namespace || name`, truncated to 16 bytes, with RFC 4122
/// version and variant bits. With [`UuidVersion::NameSha1`] this is UUIDv5.
pub fn name_uuid(namespace: &[u8; 16], name: &[u8], version: UuidVersion) -> [u8; 16] {
    let mut hasher = <sha1::Sha1 as sha1::Digest>::new();
    sha1::Digest::update(&mut hasher, namespace);
    sha1::Digest::update(&mut hasher, name);
    let digest = sha1::Digest::finalize(hasher);
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    let nibble = match version {
        UuidVersion::Random => 4,
        UuidVersion::NameSha1 => 5,
    };
    bytes[6] = (bytes[6] & 0x0f) | (nibble << 4);
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    bytes
}

/// `<type>--<uuid>` in lowercase 8-4-4-4-12 form.
pub fn format_id(object_type: &str, uuid: &[u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut id = String::with_capacity(object_type.len() + 38);
    id.push_str(object_type);
    id.push_str("--");
    for (index, byte) in uuid.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            id.push('-');
        }
        id.push(char::from(HEX[usize::from(byte >> 4)]));
        id.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    id
}

/// Splits `<type>--<uuid>` when the type follows the STIX type grammar
/// (3 to 250 characters of `a-z`, `0-9`, and `-`, starting with a letter)
/// and the UUID is lowercase RFC 4122 text with version 1 to 5.
pub fn split_id(id: &str) -> Option<(&str, &str)> {
    let (object_type, uuid) = id.split_once("--")?;
    (valid_type(object_type) && valid_uuid(uuid)).then_some((object_type, uuid))
}

fn valid_type(value: &str) -> bool {
    let bytes = value.as_bytes();
    (3..=250).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && !bytes.ends_with(b"-")
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
}

fn valid_uuid(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 36
        && bytes.iter().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                *byte == b'-'
            } else {
                byte.is_ascii_digit() || (b'a'..=b'f').contains(byte)
            }
        })
        && (b'1'..=b'5').contains(&bytes[14])
        && matches!(bytes[19], b'8' | b'9' | b'a' | b'b')
}

/// UUIDv5 SCO id over the canonical form of `contributing`.
pub fn sco_id(object_type: &str, contributing: &JsonObject) -> Result<String, Overflow> {
    let text = write_object(contributing, Order::Canonical, MAX_ID_INPUT_BYTES)?;
    Ok(format_id(
        object_type,
        &name_uuid(&SCO_NAMESPACE, text.as_bytes(), UuidVersion::NameSha1),
    ))
}

/// The `file` SCO id. Only one hash contributes, chosen in the `stix2`
/// preference order, so adding MD5 or SHA-1 changes the id, and so does
/// leaving the name out.
pub fn file_id(
    md5: Option<&str>,
    sha1: Option<&str>,
    sha256: &str,
    name: Option<&str>,
) -> Result<String, Overflow> {
    let (algorithm, value) = match (md5, sha1) {
        (Some(md5), _) => ("MD5", md5),
        (None, Some(sha1)) => ("SHA-1", sha1),
        (None, None) => ("SHA-256", sha256),
    };
    let mut hashes = JsonObject::new();
    hashes.insert(algorithm, value);
    let mut contributing = JsonObject::new();
    contributing.insert("hashes", Json::Object(hashes));
    if let Some(name) = name {
        contributing.insert("name", name);
    }
    sco_id("file", &contributing)
}

/// A deterministic SDO or bundle id over `(type, sample_sha256, kind, value)`,
/// with version-4 bits (see the module documentation).
pub fn derived_id(
    object_type: &str,
    sample_sha256: &str,
    kind: &str,
    value: Json,
) -> Result<String, Overflow> {
    let mut input = JsonObject::new();
    input.insert("kind", kind);
    input.insert("sample_sha256", sample_sha256);
    input.insert("type", object_type);
    input.insert("value", value);
    let text = write_object(&input, Order::Canonical, MAX_ID_INPUT_BYTES)?;
    Ok(format_id(
        object_type,
        &name_uuid(&DERIVED_NAMESPACE, text.as_bytes(), UuidVersion::Random),
    ))
}

/// Serializes `value` without whitespace. Fails with [`Overflow`] as soon as
/// the text would exceed `limit` bytes, before allocating past it.
pub fn write(value: &Json, order: Order, limit: usize) -> Result<String, Overflow> {
    write_root(Root::Value(value), order, limit)
}

/// [`write`] for an object held outside a [`Json`] value.
pub fn write_object(object: &JsonObject, order: Order, limit: usize) -> Result<String, Overflow> {
    write_root(Root::Object(object), order, limit)
}

enum Root<'a> {
    Value(&'a Json),
    Object(&'a JsonObject),
}

enum Frame<'a> {
    Array(std::slice::Iter<'a, Json>, bool),
    Object(std::vec::IntoIter<&'a (String, Json)>, bool),
}

struct Output {
    text: String,
    limit: usize,
}

impl Output {
    fn push(&mut self, text: &str) -> Result<(), Overflow> {
        if text.len() > self.limit - self.text.len() {
            return Err(Overflow);
        }
        self.text.push_str(text);
        Ok(())
    }
}

fn object_frame<'a>(object: &'a JsonObject, order: Order) -> Frame<'a> {
    let mut entries: Vec<&(String, Json)> = object.entries.iter().collect();
    if order == Order::Canonical {
        entries.sort_by(|left, right| utf16_cmp(&left.0, &right.0));
    }
    Frame::Object(entries.into_iter(), true)
}

fn write_root(root: Root<'_>, order: Order, limit: usize) -> Result<String, Overflow> {
    let mut out = Output {
        text: String::new(),
        limit,
    };
    let mut stack = Vec::new();
    let mut next = match root {
        Root::Value(value) => Some(value),
        Root::Object(object) => {
            out.push("{")?;
            stack.push(object_frame(object, order));
            None
        }
    };
    loop {
        if let Some(value) = next.take() {
            match value {
                Json::Null => out.push("null")?,
                Json::Bool(true) => out.push("true")?,
                Json::Bool(false) => out.push("false")?,
                Json::Number(number) => write_number(&mut out, *number, order)?,
                Json::String(text) => write_string(&mut out, text)?,
                Json::Array(items) => {
                    out.push("[")?;
                    stack.push(Frame::Array(items.iter(), true));
                }
                Json::Object(object) => {
                    out.push("{")?;
                    stack.push(object_frame(object, order));
                }
            }
        }
        let Some(frame) = stack.last_mut() else {
            break;
        };
        match frame {
            Frame::Array(items, first) => match items.next() {
                Some(item) => {
                    if !std::mem::replace(first, false) {
                        out.push(",")?;
                    }
                    next = Some(item);
                }
                None => {
                    out.push("]")?;
                    stack.pop();
                }
            },
            Frame::Object(entries, first) => match entries.next() {
                Some((key, value)) => {
                    if !std::mem::replace(first, false) {
                        out.push(",")?;
                    }
                    write_string(&mut out, key)?;
                    out.push(":")?;
                    next = Some(value);
                }
                None => {
                    out.push("}")?;
                    stack.pop();
                }
            },
        }
    }
    Ok(out.text)
}

/// Orders strings by UTF-16 code units, as RFC 8785 sorts object keys.
pub fn utf16_cmp(left: &str, right: &str) -> Ordering {
    left.encode_utf16().cmp(right.encode_utf16())
}

/// A JSON string literal as `JSON.stringify` and RFC 8785 write it.
pub fn string_literal(text: &str) -> String {
    let mut out = Output {
        text: String::with_capacity(text.len() + 2),
        limit: usize::MAX,
    };
    // An unlimited output cannot overflow.
    let _ = write_string(&mut out, text);
    out.text
}

fn write_string(out: &mut Output, text: &str) -> Result<(), Overflow> {
    out.push("\"")?;
    let mut start = 0;
    for (index, byte) in text.bytes().enumerate() {
        let short = match byte {
            b'"' => "\\\"",
            b'\\' => "\\\\",
            0x08 => "\\b",
            0x09 => "\\t",
            0x0a => "\\n",
            0x0c => "\\f",
            0x0d => "\\r",
            0x00..=0x1f => "",
            _ => continue,
        };
        // Every escaped byte is ASCII, so both slice ends are char boundaries.
        out.push(&text[start..index])?;
        if short.is_empty() {
            out.push(&format!("\\u{byte:04x}"))?;
        } else {
            out.push(short)?;
        }
        start = index + 1;
    }
    out.push(&text[start..])?;
    out.push("\"")
}

fn write_number(out: &mut Output, number: JsonNumber, order: Order) -> Result<(), Overflow> {
    let text = match number {
        JsonNumber::Unsigned(value)
            if order == Order::Insertion || value <= EXACT_INTEGER_LIMIT =>
        {
            value.to_string()
        }
        JsonNumber::Negative(value)
            if order == Order::Insertion || value.unsigned_abs() <= EXACT_INTEGER_LIMIT =>
        {
            value.to_string()
        }
        // Precision loss is the RFC 8785 rule for integers past 2^53.
        JsonNumber::Unsigned(value) => es_number(value as f64),
        JsonNumber::Negative(value) => es_number(value as f64),
        JsonNumber::Float(value) => es_number(value),
    };
    out.push(&text)
}

/// ECMAScript `Number::toString` for a finite double (RFC 8785 section 3.2.2.3).
/// Non-finite values never reach here; they print as `null` like JavaScript.
pub fn es_number(value: f64) -> String {
    if !value.is_finite() {
        return "null".into();
    }
    if value == 0.0 {
        return "0".into();
    }
    let magnitude = value.abs();
    // Rust's `{:e}` gives the fewest digits that round-trip, which fixes k.
    // ECMAScript takes, of the k-digit strings that round-trip, the one closest
    // to the exact value, ties to even. When two of them round-trip and the
    // double lies exactly between them, `{:e}` may take either.
    let Some(shortest) = scientific_digits(&format!("{magnitude:e}")) else {
        return "null".into();
    };
    // `{:.*e}` rounds the exact value to k digits half to even, which is the
    // answer whenever it round-trips. At an exact power of two the interval
    // below the value is half as wide as the one above, so that nearest string
    // can fall outside it; the shortest digits are then the closest k-digit
    // string inside it. Both digits and exponent come from the chosen string.
    let precision = shortest.0.len().saturating_sub(1);
    let nearest_text = format!("{magnitude:.precision$e}");
    let (mut digits, exponent) = match scientific_digits(&nearest_text) {
        Some(nearest) if nearest_text.parse::<f64>() == Ok(magnitude) => nearest,
        _ => shortest,
    };
    while digits.len() > 1 && digits.ends_with('0') {
        digits.pop();
    }
    let k = digits.len() as i32;
    let n = exponent + 1;
    let mut text = String::with_capacity(k as usize + 26);
    if value < 0.0 {
        text.push('-');
    }
    if k <= n && n <= 21 {
        text.push_str(&digits);
        text.extend(std::iter::repeat_n('0', (n - k) as usize));
    } else if 0 < n && n <= 21 {
        text.push_str(&digits[..n as usize]);
        text.push('.');
        text.push_str(&digits[n as usize..]);
    } else if -6 < n && n <= 0 {
        text.push_str("0.");
        text.extend(std::iter::repeat_n('0', (-n) as usize));
        text.push_str(&digits);
    } else {
        text.push_str(&digits[..1]);
        if k > 1 {
            text.push('.');
            text.push_str(&digits[1..]);
        }
        text.push('e');
        text.push(if n >= 1 { '+' } else { '-' });
        text.push_str(&(n - 1).unsigned_abs().to_string());
    }
    text
}

/// Splits Rust's `d[.ddd]e<exponent>` into its digits and exponent.
fn scientific_digits(text: &str) -> Option<(String, i32)> {
    let (mantissa, exponent) = text.split_once('e')?;
    let digits: String = mantissa.chars().filter(|c| *c != '.').collect();
    Some((digits, exponent.parse().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn object(entries: &[(&str, Json)]) -> JsonObject {
        let mut object = JsonObject::new();
        for (key, value) in entries {
            object.insert(*key, value.clone());
        }
        object
    }

    #[test]
    fn file_id_matches_the_desktop_file_id_and_stix2_for_the_fixture() {
        // Pinned once from `buildStixBundle` (Node 24.18.1) and from Python
        // `uuid.uuid5(SCO namespace, canonical JSON)`; both gave this value.
        let sha256 = "a".repeat(64);
        assert_eq!(
            file_id(None, None, &sha256, Some("fixture.dll")).unwrap(),
            "file--9ab75408-11fc-58b6-a7da-e069b9a32984"
        );
        assert_eq!(
            file_id(None, None, &sha256, None).unwrap(),
            "file--75cb38d5-2055-5354-b75a-8299a2d670b5"
        );
    }

    #[test]
    fn file_id_uses_one_hash_in_the_stix2_preference_order() {
        // Python `uuid.uuid5` over `{"hashes":{"MD5":…},"name":"fixture.dll"}`
        // and over the SHA-1 form, as `stix2.base._choose_one_hash` selects.
        let (md5, sha1, sha256) = ("c".repeat(32), "d".repeat(40), "a".repeat(64));
        let name = Some("fixture.dll");
        let with_md5 = file_id(Some(&md5), Some(&sha1), &sha256, name).unwrap();
        assert_eq!(with_md5, "file--e9b8ea00-127c-5d2f-8b6b-676a611bcc2e");
        assert_eq!(file_id(Some(&md5), None, &sha256, name).unwrap(), with_md5);
        assert_eq!(
            file_id(None, Some(&sha1), &sha256, name).unwrap(),
            "file--223a31f5-588f-535b-95e5-ef7119cfa379"
        );
    }

    #[test]
    fn uuid_bits_and_id_grammar() {
        let v5 = name_uuid(&SCO_NAMESPACE, b"x", UuidVersion::NameSha1);
        let v4 = name_uuid(&SCO_NAMESPACE, b"x", UuidVersion::Random);
        assert_eq!((v5[6] >> 4, v5[8] >> 6), (5, 0b10));
        assert_eq!((v4[6] >> 4, v4[8] >> 6), (4, 0b10));
        assert_eq!(v5[..6], v4[..6]);
        let id = format_id("malware-analysis", &v4);
        assert_eq!(
            split_id(&id).map(|(kind, _)| kind),
            Some("malware-analysis")
        );
        for bad in [
            "file--9AB75408-11fc-58b6-a7da-e069b9a32984",
            "file--9ab75408-11fc-08b6-a7da-e069b9a32984",
            "file--9ab75408-11fc-58b6-c7da-e069b9a32984",
            "file--9ab75408-11fc-58b6-a7da-e069b9a3298",
            "fi--9ab75408-11fc-58b6-a7da-e069b9a32984",
            "File--9ab75408-11fc-58b6-a7da-e069b9a32984",
            "file-9ab75408-11fc-58b6-a7da-e069b9a32984",
            "x-a---9ab75408-11fc-58b6-a7da-e069b9a32984",
        ] {
            assert_eq!(split_id(bad), None, "{bad}");
        }
    }

    #[test]
    fn derived_ids_are_stable_and_separate_every_input() {
        let sha = "a".repeat(64);
        let base = derived_id("note", &sha, "k", Json::from("v")).unwrap();
        assert_eq!(
            base,
            derived_id("note", &sha, "k", Json::from("v")).unwrap()
        );
        assert_eq!(&base[..6], "note--");
        assert_eq!(&base[20..21], "4");
        for other in [
            derived_id("note", &"b".repeat(64), "k", Json::from("v")).unwrap(),
            derived_id("note", &sha, "k2", Json::from("v")).unwrap(),
            derived_id("note", &sha, "k", Json::from("v2")).unwrap(),
        ] {
            assert_ne!(base, other);
        }
        // The type is part of the hashed input, so the UUID changes with it.
        let other_type = derived_id("identity", &sha, "k", Json::from("v")).unwrap();
        assert_ne!(base["note--".len()..], other_type["identity--".len()..]);
        // Structured values are canonicalized, so key order does not matter.
        let forward = object(&[("a", Json::from(1u64)), ("b", Json::from(2u64))]);
        let reverse = object(&[("b", Json::from(2u64)), ("a", Json::from(1u64))]);
        assert_eq!(
            derived_id("note", &sha, "k", Json::Object(forward)).unwrap(),
            derived_id("note", &sha, "k", Json::Object(reverse)).unwrap()
        );
    }

    #[test]
    fn numbers_format_like_ecmascript() {
        // `JSON.stringify` of each double, from Node 24.18.1 (RFC 8785 Appendix B bit patterns).
        let vectors = [
            (0x0000000000000000u64, "0"),
            (0x8000000000000000, "0"),
            (0x0000000000000001, "5e-324"),
            (0x8000000000000001, "-5e-324"),
            (0x7fefffffffffffff, "1.7976931348623157e+308"),
            (0xffefffffffffffff, "-1.7976931348623157e+308"),
            (0x4340000000000000, "9007199254740992"),
            (0xc340000000000000, "-9007199254740992"),
            (0x4430000000000000, "295147905179352830000"),
            (0x44b52d02c7e14af5, "9.999999999999997e+22"),
            (0x44b52d02c7e14af6, "1e+23"),
            (0x44b52d02c7e14af7, "1.0000000000000001e+23"),
            (0x444b1ae4d6e2ef4e, "999999999999999700000"),
            (0x444b1ae4d6e2ef4f, "999999999999999900000"),
            (0x444b1ae4d6e2ef50, "1e+21"),
            (0x3eb0c6f7a0b5ed8c, "9.999999999999997e-7"),
            (0x3eb0c6f7a0b5ed8d, "0.000001"),
            (0x41b3de4355555553, "333333333.3333332"),
            (0x41b3de4355555554, "333333333.33333325"),
            (0x41b3de4355555555, "333333333.3333333"),
            (0x41b3de4355555556, "333333333.3333334"),
            (0x41b3de4355555557, "333333333.33333343"),
            (0xbecbf647612f3696, "-0.0000033333333333333333"),
            (0x43143ff3c1cb0959, "1424953923781206.2"),
            // 2^-24, -2^-24 and 2^89: exact powers of two, also from Node 24.18.1.
            (0x3e70000000000000, "5.960464477539063e-8"),
            (0xbe70000000000000, "-5.960464477539063e-8"),
            (0x4580000000000000, "6.189700196426902e+26"),
        ];
        for (bits, expected) in vectors {
            assert_eq!(es_number(f64::from_bits(bits)), expected, "{bits:016x}");
        }
        for (value, expected) in [
            (0.5, "0.5"),
            (0.1, "0.1"),
            (1e-7, "1e-7"),
            (123456.789, "123456.789"),
            (1.5e300, "1.5e+300"),
            (100.0, "100"),
            (-2.5e-8, "-2.5e-8"),
            (4096.0, "4096"),
        ] {
            assert_eq!(es_number(value), expected);
        }
        assert_eq!(es_number(f64::NAN), "null");
    }

    #[test]
    fn powers_of_two_take_the_closest_digits_that_round_trip() {
        // Every power of two in range whose nearest 16-digit string lies outside
        // the narrower rounding interval below it and so reads back as another
        // double. `JSON.stringify` of each, from Node 24.18.1.
        let vectors = [
            (0x0060000000000000u64, "7.120236347223045e-307"),
            (0x0100000000000000, "7.291122019556398e-304"),
            (0x0420000000000000, "8.209073602596753e-289"),
            (0x0660000000000000, "5.641232424577593e-278"),
            (0x0d70000000000000, "5.858190679279809e-244"),
            (0x0e80000000000000, "7.678447687145631e-239"),
            (0x0eb0000000000000, "6.142758149716505e-238"),
            (0x0f50000000000000, "6.290184345309701e-235"),
            (0x13e0000000000000, "5.940911144672375e-213"),
            (0x1480000000000000, "6.083493012144512e-210"),
            (0x1690000000000000, "5.225680706521042e-200"),
            (0x1730000000000000, "5.351097043477547e-197"),
            (0x1da0000000000000, "5.426657103235053e-166"),
            (0x2020000000000000, "5.966672584960166e-154"),
            (0x20f0000000000000, "4.887898181599368e-150"),
            (0x2160000000000000, "6.256509672447191e-148"),
            (0x2800000000000000, "5.075883674631299e-116"),
            (0x2910000000000000, "6.653062250012736e-111"),
            (0x2d70000000000000, "7.854549544476363e-90"),
            (0x3730000000000000, "7.174648137343064e-43"),
            (0x39e0000000000000, "6.310887241768095e-30"),
            (0x3b20000000000000, "6.617444900424222e-24"),
            (0x3d30000000000000, "5.684341886080802e-14"),
            (0x3e70000000000000, "5.960464477539063e-8"),
            (0x4580000000000000, "6.189700196426902e+26"),
            (0x4790000000000000, "5.316911983139664e+36"),
            (0x4830000000000000, "5.444517870735016e+39"),
            (0x4ab0000000000000, "5.986310706507379e+51"),
            (0x4b50000000000000, "6.129982163463556e+54"),
            (0x5120000000000000, "6.070840288205404e+82"),
            (0x5300000000000000, "6.518515124270356e+91"),
            (0x5580000000000000, "7.167183174968974e+103"),
            (0x5790000000000000, "6.156563468186638e+113"),
            (0x58d0000000000000, "6.455624695217272e+119"),
            (0x5940000000000000, "8.263199609878108e+121"),
            (0x5e00000000000000, "6.243497100631985e+144"),
            (0x6150000000000000, "5.623642243178996e+160"),
            (0x61f0000000000000, "5.758609657015292e+163"),
            (0x6290000000000000, "5.896816288783659e+166"),
            (0x63d0000000000000, "6.183260036827614e+172"),
            (0x6510000000000000, "6.483618076376552e+178"),
            (0x6c50000000000000, "5.386379163185535e+213"),
            (0x7220000000000000, "5.334411546303884e+241"),
            (0x75e0000000000000, "6.150157786156811e+259"),
            (0x77f0000000000000, "5.282945311356653e+269"),
            (0x7cf0000000000000, "6.386688990511104e+293"),
        ];
        for (bits, expected) in vectors {
            let value = f64::from_bits(bits);
            assert_eq!(es_number(value), expected, "{bits:016x}");
            assert_eq!(es_number(-value), format!("-{expected}"), "{bits:016x}");
        }
    }

    #[test]
    fn every_power_of_two_and_its_neighbours_round_trip_with_the_fewest_digits() {
        // ECMAScript requires digits that read back as the same double and no
        // more of them than the shortest such string. Exact powers of two are
        // the only doubles with a lopsided rounding interval.
        fn significant_digits(text: &str) -> usize {
            let mantissa = text.split('e').next().unwrap_or_default();
            let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
            digits.trim_start_matches('0').trim_end_matches('0').len()
        }
        let mut checked = 0;
        for exponent in -1074i32..=1023 {
            let bits = if exponent < -1022 {
                1u64 << (exponent + 1074)
            } else {
                ((exponent + 1023) as u64) << 52
            };
            for candidate in [bits - 1, bits, bits + 1] {
                let value = f64::from_bits(candidate);
                if candidate == 0 || !value.is_finite() {
                    continue;
                }
                let fewest = significant_digits(&format!("{value:e}"));
                for signed in [value, -value] {
                    let text = es_number(signed);
                    assert_eq!(text.parse::<f64>(), Ok(signed), "{candidate:016x} {text}");
                    assert_eq!(significant_digits(&text), fewest, "{candidate:016x} {text}");
                    checked += 1;
                }
            }
        }
        assert_eq!(checked, 2 * 6293);
    }

    #[test]
    fn integers_past_2_pow_53_are_exact_in_insertion_order_and_rounded_canonically() {
        let value = Json::Number(JsonNumber::Unsigned(9_007_199_254_740_993));
        assert_eq!(
            write(&value, Order::Insertion, 64).unwrap(),
            "9007199254740993"
        );
        assert_eq!(
            write(&value, Order::Canonical, 64).unwrap(),
            "9007199254740992"
        );
        let negative = Json::Number(JsonNumber::Negative(-5));
        assert_eq!(write(&negative, Order::Canonical, 64).unwrap(), "-5");
    }

    #[test]
    fn strings_escape_like_json_stringify() {
        // `JSON.stringify` outputs from Node 24.18.1.
        assert_eq!(
            string_literal("quote\" back\\slash"),
            r#""quote\" back\\slash""#
        );
        assert_eq!(
            string_literal("\u{0}\u{1}\u{8}\u{9}\u{a}\u{b}\u{c}\u{d}\u{1f}"),
            r#""\u0000\u0001\b\t\n\u000b\f\r\u001f""#
        );
        assert_eq!(
            string_literal("\u{7f}\u{2028}\u{2029}名前😀"),
            "\"\u{7f}\u{2028}\u{2029}名前😀\""
        );
    }

    #[test]
    fn canonical_order_sorts_keys_by_utf16_code_units() {
        // RFC 8785 section 3.2.3 sorting example.
        let input = object(&[
            ("\u{20ac}", Json::from("Euro Sign")),
            ("\r", Json::from("Carriage Return")),
            ("\u{fb33}", Json::from("Hebrew Letter Dalet With Dagesh")),
            ("1", Json::from("One")),
            ("\u{1f600}", Json::from("Emoji: Grinning Face")),
            ("\u{80}", Json::from("Control")),
            ("\u{f6}", Json::from("Latin Small Letter O With Diaeresis")),
        ]);
        assert_eq!(
            write_object(&input, Order::Canonical, 4096).unwrap(),
            concat!(
                "{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"\u{80}\":\"Control\",",
                "\"\u{f6}\":\"Latin Small Letter O With Diaeresis\",\"\u{20ac}\":\"Euro Sign\",",
                "\"\u{1f600}\":\"Emoji: Grinning Face\",\"\u{fb33}\":\"Hebrew Letter Dalet With Dagesh\"}"
            )
        );
        let insertion = write_object(&input, Order::Insertion, 4096).unwrap();
        assert!(insertion.starts_with("{\"\u{20ac}\":"));
    }

    #[test]
    fn writer_stops_at_the_limit_and_handles_any_depth() {
        let text = Json::from("x".repeat(100));
        assert_eq!(write(&text, Order::Insertion, 102).unwrap().len(), 102);
        assert_eq!(write(&text, Order::Insertion, 101), Err(Overflow));

        let mut deep = Json::Array(Vec::new());
        for _ in 0..200_000 {
            deep = Json::Array(vec![deep]);
        }
        let written = write(&deep, Order::Canonical, usize::MAX).unwrap();
        assert_eq!(written.len(), 2 * 200_001);
        assert!(written.starts_with("[[[") && written.ends_with("]]]"));
        // Tear the nesting down iteratively; the default drop would recurse.
        let mut current = deep;
        while let Json::Array(mut items) = current {
            current = items.pop().unwrap_or(Json::Null);
        }
    }
}
