//! Bounded CPython 3.12 marshal reader. Code objects are data throughout.

use super::code::CodeObject;
use crate::{cancellation::Cancellation, image::FileSpan};

const MAX_DEPTH: usize = 64;
const MAX_OBJECTS: usize = 1_000_000;
const MAX_CODE_OBJECTS: usize = 65_536;
pub(super) const MAX_CODE_BYTES: usize = 1024 * 1024;
const MAX_INPUT: usize = 64 * 1024 * 1024;
const FLAG_REFERENCE: u8 = 0x80;

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub depth: usize,
    pub objects: usize,
    pub code_objects: usize,
    pub code_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            depth: MAX_DEPTH,
            objects: MAX_OBJECTS,
            code_objects: MAX_CODE_OBJECTS,
            code_bytes: MAX_CODE_BYTES,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InputLimit,
    Depth { at: usize },
    Objects { at: usize },
    CodeObjects { at: usize },
    CodeBytes { at: usize },
    Truncated { at: usize },
    TrailingBytes { at: usize },
    InvalidLength { at: usize },
    InvalidTag { at: usize, tag: u8 },
    InvalidReference { at: usize, index: i32 },
    InvalidNumber { at: usize },
    InvalidText { at: usize },
    InvalidCode { at: usize },
    Cancelled,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct ObjectId(usize);

#[derive(Debug, Eq, PartialEq)]
pub struct Bytes<'a> {
    pub data: &'a [u8],
    pub source: FileSpan,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Text<'a> {
    pub bytes: Bytes<'a>,
    pub interned: bool,
}

impl<'a> Text<'a> {
    /// Python strings can contain unpaired surrogates. `bytes` preserves them.
    pub fn utf8(&self) -> Option<&'a str> {
        std::str::from_utf8(self.bytes.data).ok()
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum Integer<'a> {
    Small(i64),
    Long {
        negative: bool,
        digits_le: Bytes<'a>,
    },
}

#[derive(Debug, Eq, PartialEq)]
pub enum Value<'a> {
    None,
    Bool(bool),
    StopIteration,
    Ellipsis,
    Integer(Integer<'a>),
    Float(u64),
    Complex { real: u64, imaginary: u64 },
    Bytes(Bytes<'a>),
    Text(Text<'a>),
    Tuple(Vec<ObjectId>),
    List(Vec<ObjectId>),
    Dictionary(Vec<(ObjectId, ObjectId)>),
    Set(Vec<ObjectId>),
    FrozenSet(Vec<ObjectId>),
    Code(Box<CodeObject>),
    Reference(ObjectId),
}

#[derive(Debug, Eq, PartialEq)]
pub struct Node<'a> {
    pub source: FileSpan,
    pub value: Value<'a>,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Document<'a> {
    nodes: Vec<Node<'a>>,
    root: ObjectId,
}

impl<'a> Document<'a> {
    pub fn root_id(&self) -> ObjectId {
        self.root
    }

    pub fn root(&self) -> Option<&Node<'a>> {
        self.get(self.root)
    }

    pub fn get(&self, id: ObjectId) -> Option<&Node<'a>> {
        self.nodes.get(id.0)
    }

    pub fn resolve(&self, id: ObjectId) -> Option<&Node<'a>> {
        let node = self.get(id)?;
        match node.value {
            Value::Reference(target) => self.get(target),
            _ => Some(node),
        }
    }

    pub fn nodes(&self) -> impl Iterator<Item = (ObjectId, &Node<'a>)> {
        self.nodes
            .iter()
            .enumerate()
            .map(|(at, node)| (ObjectId(at), node))
    }
}

pub fn read<'a>(
    bytes: &'a [u8],
    limits: &Limits,
    cancel: Cancellation<'_>,
) -> Result<Document<'a>, Error> {
    read_at(bytes, 0, limits, cancel)
}

pub(super) fn read_at<'a>(
    bytes: &'a [u8],
    base: usize,
    limits: &Limits,
    cancel: Cancellation<'_>,
) -> Result<Document<'a>, Error> {
    if bytes.len() > MAX_INPUT {
        return Err(Error::InputLimit);
    }
    cancel.check().map_err(|_| Error::Cancelled)?;
    let mut reader = Reader {
        bytes,
        base,
        cursor: 0,
        cancel,
        seen: 0,
        codes: 0,
        nodes: Vec::new(),
        references: Vec::new(),
        limits: Limits {
            depth: limits.depth.min(MAX_DEPTH),
            objects: limits.objects.min(MAX_OBJECTS),
            code_objects: limits.code_objects.min(MAX_CODE_OBJECTS),
            code_bytes: limits.code_bytes.min(MAX_CODE_BYTES),
        },
    };
    let root = reader.object()?;
    if reader.cursor != bytes.len() {
        return Err(Error::TrailingBytes {
            at: reader.offset(),
        });
    }
    Ok(Document {
        nodes: reader.nodes,
        root,
    })
}

#[derive(Clone, Copy)]
enum Sequence {
    Tuple,
    List,
    Set,
    FrozenSet,
}

enum Frame {
    Items {
        kind: Sequence,
        count: usize,
        items: Vec<ObjectId>,
    },
    Dictionary {
        key: Option<ObjectId>,
        entries: Vec<(ObjectId, ObjectId)>,
    },
    Code {
        words: [u32; 5],
        fields: Vec<ObjectId>,
        first_line: Option<i32>,
    },
}

impl Frame {
    fn accept(&mut self, id: ObjectId) {
        match self {
            Self::Items { items, .. } => items.push(id),
            Self::Dictionary { key, entries } => {
                if let Some(first) = key.take() {
                    entries.push((first, id));
                } else {
                    *key = Some(id);
                }
            }
            Self::Code { fields, .. } => fields.push(id),
        }
    }
}

struct Pending {
    start: usize,
    reference: Option<usize>,
    frame: Frame,
}

enum Parsed<'a> {
    Value(Value<'a>),
    Frame(Frame),
}

struct Reader<'a, 'c> {
    bytes: &'a [u8],
    base: usize,
    cursor: usize,
    cancel: Cancellation<'c>,
    limits: Limits,
    seen: usize,
    codes: usize,
    nodes: Vec<Node<'a>>,
    references: Vec<Option<ObjectId>>,
}

impl<'a> Reader<'a, '_> {
    fn object(&mut self) -> Result<ObjectId, Error> {
        let mut parents: Vec<Pending> = Vec::new();
        loop {
            let result = if let Some(parent) = parents.last_mut()
                && self.finished(&mut parent.frame)?
            {
                let Pending {
                    start,
                    reference,
                    frame,
                } = parents.pop().expect("the pending frame was just checked");
                let value = self.finish_frame(frame, start)?;
                self.record(start, reference, value)
            } else {
                let start = self.offset();
                if parents.len() >= self.limits.depth {
                    return Err(Error::Depth { at: start });
                }
                if self.seen == self.limits.objects {
                    return Err(Error::Objects { at: start });
                }
                if self.seen.is_multiple_of(256) {
                    self.cancel.check().map_err(|_| Error::Cancelled)?;
                }
                self.seen += 1;
                let raw_tag = self.byte()?;
                let tag = raw_tag & !FLAG_REFERENCE;
                let reference = if raw_tag != tag {
                    if matches!(tag, b'r' | b'0' | b'N' | b'T' | b'F' | b'S' | b'.') {
                        return Err(Error::InvalidTag {
                            at: start,
                            tag: raw_tag,
                        });
                    }
                    let slot = self.references.len();
                    self.references.push(None);
                    Some(slot)
                } else {
                    None
                };
                match self.parse(tag, start)? {
                    Parsed::Value(value) => self.record(start, reference, value),
                    Parsed::Frame(frame) => {
                        parents.push(Pending {
                            start,
                            reference,
                            frame,
                        });
                        continue;
                    }
                }
            };
            if let Some(parent) = parents.last_mut() {
                parent.frame.accept(result);
            } else {
                return Ok(result);
            }
        }
    }

    fn record(&mut self, start: usize, reference: Option<usize>, value: Value<'a>) -> ObjectId {
        let id = ObjectId(self.nodes.len());
        self.nodes.push(Node {
            source: span(start, self.offset() - start),
            value,
        });
        if let Some(slot) = reference {
            self.references[slot] = Some(id);
        }
        id
    }

    fn parse(&mut self, tag: u8, at: usize) -> Result<Parsed<'a>, Error> {
        let value = match tag {
            b'N' => Value::None,
            b'F' | b'T' => Value::Bool(tag == b'T'),
            b'S' => Value::StopIteration,
            b'.' => Value::Ellipsis,
            b'i' => Value::Integer(Integer::Small(i64::from(self.i32()?))),
            b'I' => Value::Integer(Integer::Small(i64::from_le_bytes(self.array()?))),
            b'l' => Value::Integer(self.long(at)?),
            b'f' => Value::Float(self.float_text(at)?),
            b'g' => Value::Float(u64::from_le_bytes(self.array()?)),
            b'x' => Value::Complex {
                real: self.float_text(at)?,
                imaginary: self.float_text(at)?,
            },
            b'y' => Value::Complex {
                real: u64::from_le_bytes(self.array()?),
                imaginary: u64::from_le_bytes(self.array()?),
            },
            b's' => {
                let len = self.length()?;
                Value::Bytes(self.take(len)?)
            }
            b't' | b'u' | b'a' | b'A' | b'z' | b'Z' => Value::Text(self.text(tag, at)?),
            b'r' => {
                let index = self.i32()?;
                let id = self
                    .references
                    .get(index as usize)
                    .copied()
                    .flatten()
                    .ok_or(Error::InvalidReference { at, index })?;
                Value::Reference(id)
            }
            b'(' | b')' | b'[' | b'<' | b'>' => {
                let count = if tag == b')' {
                    usize::from(self.byte()?)
                } else {
                    self.length()?
                };
                if count > self.bytes.len() - self.cursor {
                    return Err(Error::Truncated {
                        at: self.base + self.bytes.len(),
                    });
                }
                if count > self.limits.objects - self.seen {
                    return Err(Error::Objects { at });
                }
                let kind = match tag {
                    b'(' | b')' => Sequence::Tuple,
                    b'[' => Sequence::List,
                    b'<' => Sequence::Set,
                    _ => Sequence::FrozenSet,
                };
                return Ok(Parsed::Frame(Frame::Items {
                    kind,
                    count,
                    items: Vec::new(),
                }));
            }
            b'{' => {
                return Ok(Parsed::Frame(Frame::Dictionary {
                    key: None,
                    entries: Vec::new(),
                }));
            }
            b'c' => {
                if self.codes == self.limits.code_objects {
                    return Err(Error::CodeObjects { at });
                }
                self.codes += 1;
                let mut words = [0; 5];
                for word in &mut words {
                    *word = u32::try_from(self.i32()?).map_err(|_| Error::InvalidCode { at })?;
                }
                return Ok(Parsed::Frame(Frame::Code {
                    words,
                    fields: Vec::new(),
                    first_line: None,
                }));
            }
            _ => return Err(Error::InvalidTag { at, tag }),
        };
        Ok(Parsed::Value(value))
    }

    fn finished(&mut self, frame: &mut Frame) -> Result<bool, Error> {
        Ok(match frame {
            Frame::Items { count, items, .. } => items.len() == *count,
            Frame::Dictionary { key: None, .. } if self.bytes.get(self.cursor) == Some(&b'0') => {
                self.cursor += 1;
                true
            }
            Frame::Dictionary { .. } => false,
            Frame::Code {
                fields, first_line, ..
            } => {
                if fields.len() == 8 && first_line.is_none() {
                    *first_line = Some(self.i32()?);
                }
                fields.len() == 10
            }
        })
    }

    fn finish_frame(&self, frame: Frame, at: usize) -> Result<Value<'a>, Error> {
        Ok(match frame {
            Frame::Items { kind, items, .. } => match kind {
                Sequence::Tuple => Value::Tuple(items),
                Sequence::List => Value::List(items),
                Sequence::Set => Value::Set(items),
                Sequence::FrozenSet => Value::FrozenSet(items),
            },
            Frame::Dictionary { entries, .. } => Value::Dictionary(entries),
            Frame::Code {
                words,
                fields,
                first_line,
            } => self.finish_code(words, &fields, first_line, at)?,
        })
    }

    fn finish_code(
        &self,
        words: [u32; 5],
        fields: &[ObjectId],
        first_line: Option<i32>,
        at: usize,
    ) -> Result<Value<'a>, Error> {
        let invalid = Error::InvalidCode { at };
        let &[
            bytecode,
            constants,
            names,
            locals_plus_names,
            locals_plus_kinds,
            filename,
            name,
            qualified_name,
            line_table,
            exception_table,
        ] = fields
        else {
            return Err(invalid);
        };
        let [
            argument_count,
            positional_only_count,
            keyword_only_count,
            stack_size,
            flags,
        ] = words;
        let first_line = first_line.filter(|line| *line >= 0).ok_or(invalid)?;
        let value = |id: ObjectId| {
            let node = self.nodes.get(id.0)?;
            match node.value {
                Value::Reference(next) => self.nodes.get(next.0),
                _ => Some(node),
            }
            .map(|node| &node.value)
        };
        let Some(Value::Bytes(instructions)) = value(bytecode) else {
            return Err(invalid);
        };
        if instructions.data.len() > self.limits.code_bytes {
            return Err(Error::CodeBytes { at });
        }
        if positional_only_count > argument_count || !instructions.data.len().is_multiple_of(2) {
            return Err(invalid);
        }
        for id in [constants, names, locals_plus_names] {
            if !matches!(value(id), Some(Value::Tuple(_))) {
                return Err(invalid);
            }
        }
        for id in [locals_plus_kinds, line_table, exception_table] {
            if !matches!(value(id), Some(Value::Bytes(_))) {
                return Err(invalid);
            }
        }
        for id in [filename, name, qualified_name] {
            if !matches!(value(id), Some(Value::Text(_))) {
                return Err(invalid);
            }
        }
        Ok(Value::Code(Box::new(CodeObject {
            argument_count,
            positional_only_count,
            keyword_only_count,
            stack_size,
            flags,
            bytecode,
            constants,
            names,
            locals_plus_names,
            locals_plus_kinds,
            filename,
            name,
            qualified_name,
            first_line,
            line_table,
            exception_table,
        })))
    }

    fn offset(&self) -> usize {
        self.base + self.cursor
    }

    fn byte(&mut self) -> Result<u8, Error> {
        Ok(self.array::<1>()?[0])
    }

    fn i32(&mut self) -> Result<i32, Error> {
        Ok(i32::from_le_bytes(self.array()?))
    }

    fn length(&mut self) -> Result<usize, Error> {
        let at = self.offset();
        usize::try_from(self.i32()?).map_err(|_| Error::InvalidLength { at })
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let at = self.offset();
        self.take(N)?
            .data
            .try_into()
            .map_err(|_| Error::Truncated { at })
    }

    fn take(&mut self, length: usize) -> Result<Bytes<'a>, Error> {
        let at = self.offset();
        let end = self
            .cursor
            .checked_add(length)
            .ok_or(Error::InvalidLength { at })?;
        let data = self
            .bytes
            .get(self.cursor..end)
            .ok_or(Error::Truncated { at })?;
        self.cursor = end;
        Ok(Bytes {
            data,
            source: span(at, length),
        })
    }

    fn long(&mut self, at: usize) -> Result<Integer<'a>, Error> {
        let count = self.i32()?;
        let len = (count.unsigned_abs() as usize)
            .checked_mul(2)
            .ok_or(Error::InvalidNumber { at })?;
        let digits_le = self.take(len)?;
        let (digits, _) = digits_le.data.as_chunks::<2>();
        if digits.iter().any(|digit| digit[1] & 0x80 != 0) || digits.last() == Some(&[0, 0]) {
            return Err(Error::InvalidNumber { at });
        }
        Ok(Integer::Long {
            negative: count < 0,
            digits_le,
        })
    }

    fn float_text(&mut self, at: usize) -> Result<u64, Error> {
        let len = usize::from(self.byte()?);
        let bytes = self.take(len)?;
        std::str::from_utf8(bytes.data)
            .ok()
            .and_then(|text| text.parse::<f64>().ok())
            .map(f64::to_bits)
            .ok_or(Error::InvalidNumber { at })
    }

    fn text(&mut self, tag: u8, at: usize) -> Result<Text<'a>, Error> {
        let len = if matches!(tag, b'z' | b'Z') {
            usize::from(self.byte()?)
        } else {
            self.length()?
        };
        let bytes = self.take(len)?;
        let valid = match tag {
            b't' | b'u' => valid_python_utf8(bytes.data),
            _ => bytes.data.is_ascii(),
        };
        if !valid {
            return Err(Error::InvalidText { at });
        }
        Ok(Text {
            bytes,
            interned: matches!(tag, b't' | b'A' | b'Z'),
        })
    }
}

fn valid_python_utf8(mut bytes: &[u8]) -> bool {
    while let Err(error) = std::str::from_utf8(bytes) {
        let invalid = &bytes[error.valid_up_to()..];
        let [0xed, 0xa0..=0xbf, 0x80..=0xbf, rest @ ..] = invalid else {
            return false;
        };
        bytes = rest;
    }
    true
}

fn span(offset: usize, length: usize) -> FileSpan {
    FileSpan {
        offset: offset as u64,
        length: length as u64,
    }
}
