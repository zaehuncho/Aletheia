//! Bounded reads and the versioned-envelope parse shared by the manifest,
//! truth, and input-plan readers.
//!
//! A document is read through a byte limit and then parsed twice, straight
//! from its bytes, without building a `serde_json::Value` tree:
//!
//! 1. a scan that checks the JSON syntax of the whole document (serde_json
//!    bounds nesting at 128 levels) and keeps only the top-level `format`
//!    and `version` values, skipping everything else without allocating;
//! 2. after `format` and `version` match, the typed parse.
//!
//! Checking the envelope first means a recipe handed to the program reader
//! fails as "wrong format", not as a list of unknown fields. Because no value
//! tree is built, the memory a hostile document can force before the typed
//! parse refuses it does not grow with its size (corpus WP3; T17-P2 review).
//! As with a value tree, a repeated key keeps its last value in the scan;
//! the typed parse then refuses the document as a duplicate field.

use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use serde::Deserialize;
use serde::de::{self, DeserializeOwned, Deserializer, MapAccess, SeqAccess, Visitor};

/// Why a document failed before any semantic check ran.
#[derive(Debug)]
pub(crate) enum EnvelopeError {
    Io(io::Error),
    TooLarge,
    Syntax(String),
    NotAnObject,
    WrongFormat(Option<String>),
    WrongVersion(Option<String>),
    UnknownField(String),
    Invalid(String),
}

/// Reads at most `limit` bytes of `path`. A longer file is `TooLarge`; the
/// read itself never takes more than `limit + 1` bytes, so a file that grows
/// after the length check cannot force a larger allocation.
pub(crate) fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, EnvelopeError> {
    let mut bytes = Vec::new();
    read_bounded_into(path, limit, &mut bytes)?;
    Ok(bytes)
}

/// [`read_bounded`] into `buffer`, replacing what it held. Space is reserved
/// exactly, so a buffer reused for a series of files holds one file at a
/// time and its capacity is the longest of them (unless a file grows while
/// it is read, when the read can still take at most `limit + 1` bytes).
pub(crate) fn read_bounded_into(
    path: &Path,
    limit: u64,
    buffer: &mut Vec<u8>,
) -> Result<(), EnvelopeError> {
    buffer.clear();
    let file = File::open(path).map_err(EnvelopeError::Io)?;
    let length = file.metadata().map_err(EnvelopeError::Io)?.len();
    if length > limit {
        return Err(EnvelopeError::TooLarge);
    }
    // `length <= limit`, and every limit used by this crate fits in usize.
    buffer.reserve_exact(usize::try_from(length).unwrap_or(0));
    file.take(limit.saturating_add(1))
        .read_to_end(buffer)
        .map_err(EnvelopeError::Io)?;
    if buffer.len() as u64 > limit {
        buffer.clear();
        return Err(EnvelopeError::TooLarge);
    }
    Ok(())
}

/// Parses `bytes` as a `format`/`version` envelope and deserializes it.
pub(crate) fn parse<T: DeserializeOwned>(
    bytes: &[u8],
    limit: u64,
    format: &str,
    version: u64,
) -> Result<T, EnvelopeError> {
    if bytes.len() as u64 > limit {
        return Err(EnvelopeError::TooLarge);
    }
    let Head::Object {
        format: found_format,
        version: found_version,
    } = scan(bytes)?
    else {
        return Err(EnvelopeError::NotAnObject);
    };
    match found_format {
        Some(Scalar::Text(found)) if found == format => {}
        Some(other) => return Err(EnvelopeError::WrongFormat(Some(other.render()))),
        None => return Err(EnvelopeError::WrongFormat(None)),
    }
    match found_version {
        Some(Scalar::Unsigned(found)) if found == version => {}
        Some(other) => return Err(EnvelopeError::WrongVersion(Some(other.render()))),
        None => return Err(EnvelopeError::WrongVersion(None)),
    }
    serde_json::from_slice(bytes).map_err(|error| classify(&error.to_string()))
}

/// The envelope scan (step 1 above): checks the syntax of the whole document
/// and keeps only the top-level `format` and `version`. What it keeps is
/// at most [`MAX_KEPT_TEXT`] bytes of text per field, whatever the size of
/// the document ([`Head::retained_bytes`] measures it in the tests).
fn scan(bytes: &[u8]) -> Result<Head, EnvelopeError> {
    serde_json::from_slice(bytes).map_err(|error| EnvelopeError::Syntax(error.to_string()))
}

/// serde reports an unknown field (at any depth, `deny_unknown_fields` being
/// set on every authored type) as "unknown field `name`, expected ...". The
/// serde version is pinned by `Cargo.lock`, and a test pins this message
/// shape, so reading the name back out of it is deterministic.
fn classify(message: &str) -> EnvelopeError {
    if let Some(rest) = message.strip_prefix("unknown field `")
        && let Some(end) = rest.find('`')
    {
        return EnvelopeError::UnknownField(rest[..end].to_owned());
    }
    EnvelopeError::Invalid(message.to_owned())
}

/// Longest rendering of an unexpected envelope value in a diagnostic.
const MAX_RENDER: usize = 80;
/// Longest `format` string kept for comparison; every expected format is
/// far shorter, so a longer one is only rendered and refused.
const MAX_KEPT_TEXT: usize = 256;

/// Cuts `text` to [`MAX_RENDER`] bytes on a char boundary, so a hostile file
/// cannot make the error message large.
fn cut(mut text: String) -> String {
    if text.len() > MAX_RENDER {
        let mut end = MAX_RENDER;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
        text.push_str("...");
    }
    text
}

/// The scan's view of the whole document.
enum Head {
    Object {
        format: Option<Scalar>,
        version: Option<Scalar>,
    },
    Other,
}

/// A top-level `format` or `version` value, as far as the envelope check
/// needs it: a short string, an unsigned integer, or a rendering of anything
/// else.
enum Scalar {
    Text(String),
    Unsigned(u64),
    Rendered(String),
}

impl Scalar {
    /// The value as JSON text, cut for diagnostics.
    fn render(self) -> String {
        match self {
            Self::Text(text) => cut(serde_json::to_string(&text).unwrap_or_default()),
            Self::Unsigned(number) => number.to_string(),
            Self::Rendered(text) => text,
        }
    }
}

#[cfg(test)]
impl Head {
    /// Heap bytes the scan's result holds.
    fn retained_bytes(&self) -> usize {
        let Self::Object { format, version } = self else {
            return 0;
        };
        [format, version]
            .into_iter()
            .flatten()
            .map(|scalar| match scalar {
                Scalar::Text(text) | Scalar::Rendered(text) => text.capacity(),
                Scalar::Unsigned(_) => 0,
            })
            .sum()
    }
}

/// A top-level key: `format`, `version`, or another one, recognized without
/// keeping the key text.
enum Key {
    Format,
    Version,
    Other,
}

/// A JSON value that is checked and skipped. Deserializing it walks every
/// nested value through `deserialize_any`, so serde_json applies the same
/// syntax checks and nesting limit as for a value tree, but nothing is kept.
struct Skip;

impl<'de> Deserialize<'de> for Head {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(HeadVisitor)
    }
}

impl<'de> Deserialize<'de> for Scalar {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(ScalarVisitor)
    }
}

impl<'de> Deserialize<'de> for Key {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_str(KeyVisitor)
    }
}

impl<'de> Deserialize<'de> for Skip {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(SkipVisitor)
    }
}

/// Implements every scalar and sequence `visit_*` of a visitor whose result
/// does not depend on the value, returning `$value`.
macro_rules! skip_values {
    ($value:expr) => {
        fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
            Ok($value)
        }
        fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
            Ok($value)
        }
        fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
            Ok($value)
        }
        fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
            Ok($value)
        }
        fn visit_str<E: de::Error>(self, _: &str) -> Result<Self::Value, E> {
            Ok($value)
        }
        fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok($value)
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            while seq.next_element::<Skip>()?.is_some() {}
            Ok($value)
        }
    };
}

struct SkipVisitor;

impl<'de> Visitor<'de> for SkipVisitor {
    type Value = Skip;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("any JSON value")
    }

    skip_values!(Skip);

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Skip, A::Error> {
        while map.next_entry::<Skip, Skip>()?.is_some() {}
        Ok(Skip)
    }
}

struct HeadVisitor;

impl<'de> Visitor<'de> for HeadVisitor {
    type Value = Head;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON document")
    }

    skip_values!(Head::Other);

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Head, A::Error> {
        let mut format = None;
        let mut version = None;
        while let Some(key) = map.next_key::<Key>()? {
            match key {
                Key::Format => format = Some(map.next_value::<Scalar>()?),
                Key::Version => version = Some(map.next_value::<Scalar>()?),
                Key::Other => {
                    map.next_value::<Skip>()?;
                }
            }
        }
        Ok(Head::Object { format, version })
    }
}

struct KeyVisitor;

impl Visitor<'_> for KeyVisitor {
    type Value = Key;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an object key")
    }

    fn visit_str<E: de::Error>(self, key: &str) -> Result<Key, E> {
        Ok(match key {
            "format" => Key::Format,
            "version" => Key::Version,
            _ => Key::Other,
        })
    }
}

struct ScalarVisitor;

impl<'de> Visitor<'de> for ScalarVisitor {
    type Value = Scalar;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("any JSON value")
    }

    fn visit_bool<E: de::Error>(self, value: bool) -> Result<Scalar, E> {
        Ok(Scalar::Rendered(value.to_string()))
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> Result<Scalar, E> {
        Ok(Scalar::Rendered(value.to_string()))
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Scalar, E> {
        Ok(Scalar::Unsigned(value))
    }

    fn visit_f64<E: de::Error>(self, value: f64) -> Result<Scalar, E> {
        // serde_json yields only finite numbers; render them as a value tree
        // would (`1.0`, `2.5e20`).
        let text = serde_json::Number::from_f64(value)
            .map_or_else(|| value.to_string(), |number| number.to_string());
        Ok(Scalar::Rendered(cut(text)))
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Scalar, E> {
        if value.len() <= MAX_KEPT_TEXT {
            return Ok(Scalar::Text(value.to_owned()));
        }
        let mut end = MAX_RENDER;
        while !value.is_char_boundary(end) {
            end -= 1;
        }
        let shown = serde_json::to_string(&value[..end]).unwrap_or_default();
        Ok(Scalar::Rendered(cut(format!("{shown}..."))))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Scalar, E> {
        Ok(Scalar::Rendered("null".to_owned()))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Scalar, A::Error> {
        while seq.next_element::<Skip>()?.is_some() {}
        Ok(Scalar::Rendered("[...]".to_owned()))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Scalar, A::Error> {
        while map.next_entry::<Skip, Skip>()?.is_some() {}
        Ok(Scalar::Rendered("{...}".to_owned()))
    }
}

/// Lowercase hexadecimal SHA-256 digest syntax.
pub(crate) fn is_sha256_hex(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct Doc {
        format: String,
        version: u32,
        #[serde(default)]
        items: Vec<u8>,
    }

    fn code(bytes: &[u8]) -> String {
        code_within(bytes, 1 << 20)
    }

    fn code_within(bytes: &[u8], limit: u64) -> String {
        match parse::<Doc>(bytes, limit, "f", 1) {
            Ok(_) => "ok".to_owned(),
            Err(EnvelopeError::Syntax(_)) => "syntax".to_owned(),
            Err(EnvelopeError::NotAnObject) => "not_an_object".to_owned(),
            Err(EnvelopeError::WrongFormat(found)) => format!("format:{found:?}"),
            Err(EnvelopeError::WrongVersion(found)) => format!("version:{found:?}"),
            Err(EnvelopeError::UnknownField(name)) => format!("unknown:{name}"),
            Err(EnvelopeError::Invalid(_)) => "invalid".to_owned(),
            Err(EnvelopeError::TooLarge) => "too_large".to_owned(),
            Err(EnvelopeError::Io(_)) => "io".to_owned(),
        }
    }

    #[test]
    fn classify_reads_the_unknown_field_name() {
        assert!(matches!(
            classify("unknown field `extra`, expected one of `a`, `b`"),
            EnvelopeError::UnknownField(name) if name == "extra"
        ));
        assert!(matches!(
            classify("missing field `id`"),
            EnvelopeError::Invalid(_)
        ));
    }

    #[test]
    fn envelope_checks_run_in_order_without_a_value_tree() {
        assert_eq!(code(br#"{"format":"f","version":1}"#), "ok");
        // The envelope fields may come last; the scan still finds them.
        assert_eq!(code(br#"{"items":[1,2],"version":1,"format":"f"}"#), "ok");
        // A syntax error anywhere wins over every later check.
        assert_eq!(code(br#"{"format":"g","version":1,"items":[1,}"#), "syntax");
        assert_eq!(code(br#"{"format":"f","version":1} x"#), "syntax");
        assert_eq!(code(b"[1,2]"), "not_an_object");
        assert_eq!(code(b"7"), "not_an_object");
        assert_eq!(code(br#"{"version":1}"#), "format:None");
        assert_eq!(
            code(br#"{"format":"g","version":1}"#),
            r#"format:Some("\"g\"")"#
        );
        assert_eq!(
            code(br#"{"format":[1,2],"version":1}"#),
            r#"format:Some("[...]")"#
        );
        assert_eq!(code(br#"{"format":"f"}"#), "version:None");
        assert_eq!(
            code(br#"{"format":"f","version":1.0}"#),
            r#"version:Some("1.0")"#
        );
        assert_eq!(
            code(br#"{"format":"f","version":-1}"#),
            r#"version:Some("-1")"#
        );
        assert_eq!(
            code(br#"{"format":"f","version":"1"}"#),
            r#"version:Some("\"1\"")"#
        );
        assert_eq!(
            code(br#"{"format":"f","version":1,"extra":0}"#),
            "unknown:extra"
        );
        assert_eq!(code(br#"{"format":"f","version":1,"items":7}"#), "invalid");
    }

    #[test]
    fn nesting_limit_still_applies_to_skipped_values() {
        let deep = format!(
            r#"{{"format":"f","version":1,"extra":{}{}}}"#,
            "[".repeat(200),
            "]".repeat(200)
        );
        assert_eq!(code(deep.as_bytes()), "syntax");
        let shallow = format!(
            r#"{{"format":"f","version":1,"extra":{}{}}}"#,
            "[".repeat(100),
            "]".repeat(100)
        );
        assert_eq!(code(shallow.as_bytes()), "unknown:extra");
    }

    #[test]
    fn a_repeated_envelope_key_keeps_its_last_value_then_fails_typed() {
        // As in a value tree, the last `format` is the one checked ...
        assert_eq!(
            code(br#"{"format":"f","format":"g","version":1}"#),
            r#"format:Some("\"g\"")"#
        );
        // ... and a repeated field the scan accepts is refused by the typed
        // parse, which a value tree would have merged silently.
        assert_eq!(
            code(br#"{"format":"g","format":"f","version":1}"#),
            "invalid"
        );
    }

    #[test]
    fn long_format_values_are_cut() {
        let long = format!(r#"{{"format":"{}","version":1}}"#, "é".repeat(300));
        let found = code(long.as_bytes());
        assert!(found.starts_with("format:Some("), "{found}");
        assert!(found.len() < 120, "{found}");
        assert_eq!(cut("é".repeat(100)).len(), 83);
    }

    /// A hostile document of over 3 MiB: a million-item array, a 1 MiB
    /// string, a long escaped string, and deep nesting, all before the
    /// envelope fields, whose values `format` and `version` supply.
    fn hostile(format: &str, version: &str) -> Vec<u8> {
        let mut document = String::from(r#"{"functions":["#);
        for index in 0..1_000_000 {
            if index > 0 {
                document.push(',');
            }
            document.push('0');
        }
        document.push_str(r#"],"blob":""#);
        document.push_str(&"x".repeat(1 << 20));
        document.push_str(r#"","escaped":""#);
        document.push_str(&"\\u0041".repeat(100_000));
        document.push_str(r#"","nested":"#);
        document.push_str(&"[{\"a\":".repeat(60));
        document.push('0');
        document.push_str(&"}]".repeat(60));
        document.push_str(&format!(r#","format":{format},"version":{version}}}"#));
        document.into_bytes()
    }

    /// The memory finding of the T17-P2 review (corpus WP3): the envelope
    /// check must not hold a value tree of the document. The scan's result is
    /// the only thing kept from step 1, and it stays within
    /// `MAX_KEPT_TEXT` bytes however large or deep the document is, also
    /// when `format` or `version` is itself huge. The peak heap use of the
    /// whole parse is measured with a counting allocator in tests/memory.rs.
    #[test]
    fn the_scan_keeps_only_the_envelope_fields() {
        let big_text = format!("\"{}\"", "f".repeat(1 << 20));
        let big_array = format!("[{}0]", "0,".repeat(500_000));
        let cases = [
            (r#""f""#, "1", true),
            (big_text.as_str(), "1", true),
            (big_array.as_str(), "1", true),
            (r#""f""#, big_array.as_str(), false),
            (r#""f""#, big_text.as_str(), false),
        ];
        for (format, version, version_is_one) in cases {
            let bytes = hostile(format, version);
            assert!(bytes.len() > 3 << 20, "{}", bytes.len());
            let head = scan(&bytes).unwrap_or_else(|_| panic!("scan refused a valid document"));
            let retained = head.retained_bytes();
            assert!(
                retained <= MAX_KEPT_TEXT,
                "scanning {} bytes kept {retained} bytes",
                bytes.len()
            );
            let Head::Object { version, .. } = head else {
                panic!("not an object");
            };
            assert_eq!(matches!(version, Some(Scalar::Unsigned(1))), version_is_one);
        }
        // The same documents through `parse`: the scan finds the trailing
        // envelope, and the typed parse refuses the first unknown field.
        let code = |bytes: &[u8]| code_within(bytes, 64 << 20);
        assert_eq!(code(&hostile(r#""f""#, "1")), "unknown:functions");
        assert!(code(&hostile(&big_text, "1")).starts_with("format:Some("));
        assert_eq!(
            code(&hostile(r#""f""#, &big_array)),
            r#"version:Some("[...]")"#
        );
    }

    /// The typed parse reads the bytes itself rather than a value tree:
    /// serde_json reports a position only when it parses from text.
    #[test]
    fn the_typed_parse_runs_on_the_bytes() {
        let refused = parse::<Doc>(br#"{"format":"f","version":1,"items":7}"#, 1 << 20, "f", 1);
        assert!(
            matches!(&refused, Err(EnvelopeError::Invalid(message)) if message.ends_with("at line 1 column 35")),
            "{refused:?}"
        );
    }

    #[test]
    fn a_reused_read_buffer_holds_one_file_at_its_exact_size() {
        let dir = std::env::temp_dir().join(format!("aletheia-envelope-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sizes = [600_000_usize, 1_000_000, 10, 999_999];
        let mut buffer = Vec::new();
        for (index, size) in sizes.iter().enumerate() {
            let path = dir.join(format!("{index}.bin"));
            std::fs::write(&path, vec![b'a' + index as u8; *size]).unwrap();
            read_bounded_into(&path, 1 << 20, &mut buffer).unwrap();
            assert_eq!(buffer.len(), *size);
            assert!(buffer.iter().all(|&byte| byte == b'a' + index as u8));
        }
        // Exact reservation: never more than the longest file read.
        assert_eq!(buffer.capacity(), 1_000_000);
        let path = dir.join("big.bin");
        std::fs::write(&path, vec![0_u8; 100]).unwrap();
        assert!(matches!(
            read_bounded_into(&path, 99, &mut buffer),
            Err(EnvelopeError::TooLarge)
        ));
        assert!(buffer.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sha256_syntax() {
        assert!(is_sha256_hex(&"a".repeat(64)));
        assert!(!is_sha256_hex(&"A".repeat(64)));
        assert!(!is_sha256_hex(&"a".repeat(63)));
        assert!(!is_sha256_hex(&"g".repeat(64)));
    }
}
