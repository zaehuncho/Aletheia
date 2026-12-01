//! Canonical serialization of ops, keys, and journals.
//!
//! The canonical form of an op is its compact JSON with struct fields in
//! declaration order, absent options omitted, and extension-value object keys
//! sorted by their UTF-8 bytes at every depth (independent of serde_json's
//! `preserve_order` feature). A tombstone is written without `value`; a
//! `"value": null` in input reads as the same tombstone. Equivocation, value
//! sizes, and key grouping all use these bytes.
//!
//! A journal file is a JSON array sorted by `(lamport, id)`, one op per line.

use super::{AnnotationKey, Error, MAX_JOURNAL_BYTES, MAX_OPS, Op, Value};
use crate::project::SignatureParameter;
use serde::de::{self, DeserializeSeed, SeqAccess, Visitor};
use serde::ser::{self, SerializeMap, SerializeSeq};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::cell::Cell;
use std::fmt;

/// Deepest extension value, counting the outermost value as depth 1.
pub const MAX_VALUE_DEPTH: usize = 64;

/// Canonical bytes of one op, including its signature field.
pub fn op_bytes(op: &Op) -> Result<Vec<u8>, Error> {
    Ok(serde_json::to_vec(op)?)
}

/// Canonical bytes of one op without its `signature`: the bytes a signature
/// covers.
pub fn signing_bytes(op: &Op) -> Result<Vec<u8>, Error> {
    let mut unsigned = op.clone();
    unsigned.signature = None;
    op_bytes(&unsigned)
}

/// Canonical bytes of a key. Ops group by these bytes.
pub fn key_bytes(key: &AnnotationKey) -> Result<Vec<u8>, Error> {
    Ok(serde_json::to_vec(key)?)
}

/// Write ops as a canonical journal: sorted by `(lamport, id)`, one per line.
/// Fails if the result would exceed [`MAX_JOURNAL_BYTES`].
pub fn journal_bytes(ops: &[Op]) -> Result<Vec<u8>, Error> {
    if ops.len() > MAX_OPS {
        return Err(Error::TooManyOps(ops.len()));
    }
    let mut sorted: Vec<&Op> = ops.iter().collect();
    sorted.sort_by_key(|op| (op.lamport, op.id));
    let mut out = Vec::new();
    out.push(b'[');
    for (index, op) in sorted.into_iter().enumerate() {
        out.extend_from_slice(if index == 0 { b"\n" } else { b",\n" });
        serde_json::to_writer(&mut out, op)?;
        if out.len() > MAX_JOURNAL_BYTES {
            return Err(Error::TooLarge);
        }
    }
    if !ops.is_empty() {
        out.push(b'\n');
    }
    out.extend_from_slice(b"]\n");
    if out.len() > MAX_JOURNAL_BYTES {
        return Err(Error::TooLarge);
    }
    Ok(out)
}

/// Parse a journal array. Any JSON layout is accepted; the byte cap is
/// checked before parsing and the op cap while parsing.
pub fn parse_journal(bytes: &[u8]) -> Result<Vec<Op>, Error> {
    if bytes.len() > MAX_JOURNAL_BYTES {
        return Err(Error::TooLarge);
    }
    let over = Cell::new(false);
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let parsed = BoundedOps { over: &over }.deserialize(&mut deserializer);
    if over.get() {
        return Err(Error::TooManyOps(MAX_OPS + 1));
    }
    let ops = parsed?;
    deserializer.end()?;
    Ok(ops)
}

struct BoundedOps<'a> {
    over: &'a Cell<bool>,
}

impl<'de> DeserializeSeed<'de> for BoundedOps<'_> {
    type Value = Vec<Op>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for BoundedOps<'_> {
    type Value = Vec<Op>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON array of journal ops")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut ops = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(4096));
        while let Some(op) = seq.next_element::<Op>()? {
            if ops.len() == MAX_OPS {
                self.over.set(true);
                return Err(de::Error::custom("too many journal ops"));
            }
            ops.push(op);
        }
        Ok(ops)
    }
}

/// Depth of a JSON value, computed without recursion and stopping once it
/// passes `limit`.
pub(super) fn depth_exceeds(value: &serde_json::Value, limit: usize) -> bool {
    let mut stack = vec![(value, 1usize)];
    while let Some((value, depth)) = stack.pop() {
        if depth > limit {
            return true;
        }
        match value {
            serde_json::Value::Array(items) => {
                stack.extend(items.iter().map(|item| (item, depth + 1)));
            }
            serde_json::Value::Object(map) => {
                stack.extend(map.values().map(|item| (item, depth + 1)));
            }
            _ => {}
        }
    }
    false
}

/// Canonical byte length of a value, or `None` if it cannot be serialized
/// (too deep).
pub(super) fn value_len(value: &Value) -> Option<usize> {
    let mut counter = Counter(0);
    serde_json::to_writer(&mut counter, value).ok()?;
    Some(counter.0)
}

struct Counter(usize);

impl std::io::Write for Counter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[derive(Serialize)]
struct NameRef<'a> {
    name: &'a str,
}

#[derive(Serialize)]
struct CommentRef<'a> {
    text: &'a str,
}

#[derive(Serialize)]
struct SignatureRef<'a> {
    return_type: &'a str,
    parameters: &'a [SignatureParameter],
}

#[derive(Serialize)]
struct LabelsRef<'a> {
    names: &'a [String],
}

#[derive(Serialize)]
struct ActorRef<'a> {
    display_name: &'a str,
}

#[derive(Serialize)]
struct Empty {}

impl Serialize for Value {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Value::Name { name } => NameRef { name }.serialize(serializer),
            Value::Comment { text } => CommentRef { text }.serialize(serializer),
            Value::Signature {
                return_type,
                parameters,
            } => SignatureRef {
                return_type,
                parameters,
            }
            .serialize(serializer),
            Value::Bookmark => Empty {}.serialize(serializer),
            Value::Labels { names } => LabelsRef { names }.serialize(serializer),
            Value::Actor { display_name } => ActorRef { display_name }.serialize(serializer),
            Value::Ext(value) => Sorted { value, depth: 1 }.serialize(serializer),
        }
    }
}

/// Serializes JSON with object keys sorted, refusing values deeper than
/// [`MAX_VALUE_DEPTH`] instead of recursing further.
struct Sorted<'a> {
    value: &'a serde_json::Value,
    depth: usize,
}

impl Serialize for Sorted<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.depth > MAX_VALUE_DEPTH {
            return Err(ser::Error::custom("extension value is nested too deeply"));
        }
        let depth = self.depth + 1;
        match self.value {
            serde_json::Value::Array(items) => {
                let mut seq = serializer.serialize_seq(Some(items.len()))?;
                for value in items {
                    seq.serialize_element(&Sorted { value, depth })?;
                }
                seq.end()
            }
            serde_json::Value::Object(map) => {
                let mut entries: Vec<_> = map.iter().collect();
                entries.sort_unstable_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
                let mut out = serializer.serialize_map(Some(entries.len()))?;
                for (key, value) in entries {
                    out.serialize_entry(key, &Sorted { value, depth })?;
                }
                out.end()
            }
            other => other.serialize(serializer),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NameIn {
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CommentIn {
    text: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignatureIn {
    return_type: String,
    parameters: Vec<SignatureParameter>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyIn {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LabelsIn {
    names: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ActorIn {
    display_name: String,
}

/// Decode a value in the shape its key requires.
pub(super) fn decode_value(
    key: &AnnotationKey,
    value: serde_json::Value,
) -> Result<Value, serde_json::Error> {
    Ok(match key {
        AnnotationKey::FunctionName { .. } => {
            let NameIn { name } = serde_json::from_value(value)?;
            Value::Name { name }
        }
        AnnotationKey::FunctionComment { .. } => {
            let CommentIn { text } = serde_json::from_value(value)?;
            Value::Comment { text }
        }
        AnnotationKey::FunctionSignature { .. } => {
            let SignatureIn {
                return_type,
                parameters,
            } = serde_json::from_value(value)?;
            Value::Signature {
                return_type,
                parameters,
            }
        }
        AnnotationKey::Bookmark { .. } => {
            let EmptyIn {} = serde_json::from_value(value)?;
            Value::Bookmark
        }
        AnnotationKey::SampleLabel { .. } => {
            let LabelsIn { names } = serde_json::from_value(value)?;
            Value::Labels { names }
        }
        AnnotationKey::Actor { .. } => {
            let ActorIn { display_name } = serde_json::from_value(value)?;
            Value::Actor { display_name }
        }
        AnnotationKey::Ext { .. } => Value::Ext(value),
    })
}
