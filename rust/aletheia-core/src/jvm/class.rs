//! Class-file container: header, constant pool, fields, methods, attributes.
//!
//! The reader is a bounded, checked slice walker. Every count is compared with
//! the bytes that remain before a vector is allocated, every nested attribute
//! body is parsed inside its declared length, and nothing here recurses on
//! input depth beyond the attribute limit.

use super::attrs::{self, Attribute, Diagnostic};
use super::{JvmError, MAX_CLASS_BYTES};

/// `0xCAFEBABE`, the first four bytes of every class file.
pub const MAGIC: u32 = 0xCAFE_BABE;
/// The oldest major version the format kept this layout for (Java 1.1).
pub const MIN_MAJOR: u16 = 45;
/// The newest major version the pinned JDK 21 emits. Newer files are listed
/// with `jvm.version.unknown` rather than claimed as verified.
pub const SUPPORTED_MAX_MAJOR: u16 = 65;
/// The format limit on constant-pool entries, index zero included.
pub const MAX_CP_ENTRIES: usize = 65_535;
/// The format limit on a method's `code_length`.
pub const MAX_CODE_BYTES: usize = 65_535;

/// A checked reader over one slice. Sub-readers share the slice and keep
/// absolute offsets, so every error names the byte in the file.
pub(crate) struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
    end: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            pos: 0,
            end: bytes.len(),
        }
    }

    pub(crate) fn offset(&self) -> usize {
        self.pos
    }

    pub(crate) fn remaining(&self) -> usize {
        self.end - self.pos
    }

    fn truncated(&self, needed: usize) -> JvmError {
        JvmError::Truncated {
            offset: self.pos,
            needed,
            available: self.remaining(),
        }
    }

    pub(crate) fn u1(&mut self) -> Result<u8, JvmError> {
        let byte = *self
            .bytes
            .get(self.pos)
            .filter(|_| self.pos < self.end)
            .ok_or_else(|| self.truncated(1))?;
        self.pos += 1;
        Ok(byte)
    }

    pub(crate) fn u2(&mut self) -> Result<u16, JvmError> {
        let bytes = self.take(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    pub(crate) fn u4(&mut self) -> Result<u32, JvmError> {
        let bytes = self.take(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    pub(crate) fn i4(&mut self) -> Result<i32, JvmError> {
        Ok(self.u4()? as i32)
    }

    pub(crate) fn take(&mut self, length: usize) -> Result<&'a [u8], JvmError> {
        if length > self.remaining() {
            return Err(self.truncated(length));
        }
        let start = self.pos;
        self.pos += length;
        Ok(&self.bytes[start..self.pos])
    }

    /// A reader over the next `length` bytes; the parent moves past them.
    pub(crate) fn sub(&mut self, length: usize) -> Result<Reader<'a>, JvmError> {
        if length > self.remaining() {
            return Err(self.truncated(length));
        }
        let start = self.pos;
        self.pos += length;
        Ok(Reader {
            bytes: self.bytes,
            pos: start,
            end: start + length,
        })
    }

    /// Requires the sub-reader to have consumed exactly its declared length.
    pub(crate) fn finish(&self, name: &str) -> Result<(), JvmError> {
        if self.pos == self.end {
            return Ok(());
        }
        Err(JvmError::AttributeLength {
            name: name.to_owned(),
            offset: self.pos,
            remaining: self.end - self.pos,
        })
    }

    /// Skips the rest of this reader's range; used for attributes we keep as
    /// opaque bytes.
    pub(crate) fn skip_all(&mut self) {
        self.pos = self.end;
    }
}

/// One constant-pool entry. `Unusable` is index zero and the second slot of a
/// `long` or `double`.
#[derive(Clone, Debug, PartialEq)]
pub enum Constant {
    Utf8(String),
    Integer(i32),
    Float(f32),
    Long(i64),
    Double(f64),
    Class(u16),
    String(u16),
    Fieldref { class: u16, name_and_type: u16 },
    Methodref { class: u16, name_and_type: u16 },
    InterfaceMethodref { class: u16, name_and_type: u16 },
    NameAndType { name: u16, descriptor: u16 },
    MethodHandle { kind: u8, reference: u16 },
    MethodType(u16),
    Dynamic { bootstrap: u16, name_and_type: u16 },
    InvokeDynamic { bootstrap: u16, name_and_type: u16 },
    Module(u16),
    Package(u16),
    Unusable,
}

impl Constant {
    pub fn tag_name(&self) -> &'static str {
        match self {
            Self::Utf8(_) => "Utf8",
            Self::Integer(_) => "Integer",
            Self::Float(_) => "Float",
            Self::Long(_) => "Long",
            Self::Double(_) => "Double",
            Self::Class(_) => "Class",
            Self::String(_) => "String",
            Self::Fieldref { .. } => "Fieldref",
            Self::Methodref { .. } => "Methodref",
            Self::InterfaceMethodref { .. } => "InterfaceMethodref",
            Self::NameAndType { .. } => "NameAndType",
            Self::MethodHandle { .. } => "MethodHandle",
            Self::MethodType(_) => "MethodType",
            Self::Dynamic { .. } => "Dynamic",
            Self::InvokeDynamic { .. } => "InvokeDynamic",
            Self::Module(_) => "Module",
            Self::Package(_) => "Package",
            Self::Unusable => "unusable",
        }
    }
}

/// One field or method. The two share this shape in the format.
#[derive(Clone, Debug, PartialEq)]
pub struct Member {
    pub access_flags: u16,
    pub name_index: u16,
    pub descriptor_index: u16,
    pub attributes: Vec<Attribute>,
}

impl Member {
    /// The `Code` attribute, when the member has one.
    pub fn code(&self) -> Option<&attrs::Code> {
        self.attributes
            .iter()
            .find_map(|attribute| match &attribute.data {
                attrs::AttrData::Code(code) => Some(code),
                _ => None,
            })
    }

    /// The `Exceptions` attribute's class indexes, when present.
    pub fn exceptions(&self) -> Option<&[u16]> {
        self.attributes
            .iter()
            .find_map(|attribute| match &attribute.data {
                attrs::AttrData::Exceptions(classes) => Some(classes.as_slice()),
                _ => None,
            })
    }
}

/// A parsed class file.
#[derive(Clone, Debug, PartialEq)]
pub struct ClassFile {
    pub minor_version: u16,
    pub major_version: u16,
    pub constant_pool: Vec<Constant>,
    pub access_flags: u16,
    pub this_class: u16,
    pub super_class: u16,
    pub interfaces: Vec<u16>,
    pub fields: Vec<Member>,
    pub methods: Vec<Member>,
    pub attributes: Vec<Attribute>,
    pub diagnostics: Vec<Diagnostic>,
}

impl ClassFile {
    /// The class's own name in internal form (`java/lang/String`).
    pub fn name(&self) -> Result<&str, JvmError> {
        self.class_name(self.this_class)
    }

    /// The superclass name, or `None` for `java/lang/Object`.
    pub fn super_name(&self) -> Result<Option<&str>, JvmError> {
        if self.super_class == 0 {
            return Ok(None);
        }
        self.class_name(self.super_class).map(Some)
    }

    pub fn interface_names(&self) -> Result<Vec<&str>, JvmError> {
        self.interfaces
            .iter()
            .map(|index| self.class_name(*index))
            .collect()
    }

    pub fn constant(&self, index: u16) -> Result<&Constant, JvmError> {
        self.constant_pool
            .get(index as usize)
            .ok_or(JvmError::BadConstantPoolIndex { index })
    }

    pub fn utf8(&self, index: u16) -> Result<&str, JvmError> {
        utf8_at(&self.constant_pool, index)
    }

    pub fn class_name(&self, index: u16) -> Result<&str, JvmError> {
        match self.constant(index)? {
            Constant::Class(name) => self.utf8(*name),
            other => Err(JvmError::WrongConstant {
                index,
                expected: "Class",
                found: other.tag_name(),
            }),
        }
    }

    pub fn name_and_type(&self, index: u16) -> Result<(&str, &str), JvmError> {
        match self.constant(index)? {
            Constant::NameAndType { name, descriptor } => {
                Ok((self.utf8(*name)?, self.utf8(*descriptor)?))
            }
            other => Err(JvmError::WrongConstant {
                index,
                expected: "NameAndType",
                found: other.tag_name(),
            }),
        }
    }

    /// Resolve a `Fieldref`, `Methodref`, or `InterfaceMethodref`.
    pub fn member_ref(&self, index: u16) -> Result<MemberRef<'_>, JvmError> {
        let (kind, class, name_and_type) = match self.constant(index)? {
            Constant::Fieldref {
                class,
                name_and_type,
            } => (MemberKind::Field, *class, *name_and_type),
            Constant::Methodref {
                class,
                name_and_type,
            } => (MemberKind::Method, *class, *name_and_type),
            Constant::InterfaceMethodref {
                class,
                name_and_type,
            } => (MemberKind::InterfaceMethod, *class, *name_and_type),
            other => {
                return Err(JvmError::WrongConstant {
                    index,
                    expected: "Fieldref, Methodref, or InterfaceMethodref",
                    found: other.tag_name(),
                });
            }
        };
        let (name, descriptor) = self.name_and_type(name_and_type)?;
        Ok(MemberRef {
            kind,
            class: self.class_name(class)?,
            name,
            descriptor,
        })
    }

    /// The `BootstrapMethods` attribute, when present.
    pub fn bootstrap_methods(&self) -> Option<&[attrs::BootstrapMethod]> {
        self.attributes
            .iter()
            .find_map(|attribute| match &attribute.data {
                attrs::AttrData::BootstrapMethods(methods) => Some(methods.as_slice()),
                _ => None,
            })
    }
}

/// Which kind of member a constant pool reference names.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MemberKind {
    Field,
    Method,
    InterfaceMethod,
}

impl MemberKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Field => "Field",
            Self::Method => "Method",
            Self::InterfaceMethod => "InterfaceMethod",
        }
    }
}

/// A resolved field or method reference.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MemberRef<'a> {
    pub kind: MemberKind,
    pub class: &'a str,
    pub name: &'a str,
    pub descriptor: &'a str,
}

/// Parse a complete class file.
pub fn parse(bytes: &[u8]) -> Result<ClassFile, JvmError> {
    if bytes.len() > MAX_CLASS_BYTES {
        return Err(JvmError::ClassTooLarge {
            length: bytes.len(),
        });
    }
    let mut reader = Reader::new(bytes);
    let magic = reader.u4()?;
    if magic != MAGIC {
        return Err(JvmError::BadMagic { found: magic });
    }
    let minor_version = reader.u2()?;
    let major_version = reader.u2()?;
    if major_version < MIN_MAJOR {
        return Err(JvmError::UnsupportedVersion {
            major: major_version,
        });
    }
    let mut diagnostics = Vec::new();
    if major_version > SUPPORTED_MAX_MAJOR {
        diagnostics.push(Diagnostic::new(
            "jvm.version.unknown",
            format!(
                "class-file major version {major_version} is newer than the pinned JDK 21 \
                 emits ({SUPPORTED_MAX_MAJOR}); the class is listed but not claimed as verified"
            ),
            Some(4),
        ));
    }
    let constant_pool = parse_constant_pool(&mut reader, super::MAX_DECODED_UTF8_BYTES)?;
    let access_flags = reader.u2()?;
    let this_class = reader.u2()?;
    let super_class = reader.u2()?;
    let interface_count = reader.u2()? as usize;
    if interface_count > reader.remaining() / 2 {
        return Err(JvmError::Truncated {
            offset: reader.offset(),
            needed: interface_count.saturating_mul(2),
            available: reader.remaining(),
        });
    }
    let mut interfaces = Vec::with_capacity(interface_count);
    for _ in 0..interface_count {
        interfaces.push(reader.u2()?);
    }
    let fields = parse_members(&mut reader, &constant_pool, &mut diagnostics)?;
    let methods = parse_members(&mut reader, &constant_pool, &mut diagnostics)?;
    let attributes = attrs::parse_attributes(&mut reader, &constant_pool, 0, &mut diagnostics)?;
    if reader.remaining() > 0 {
        diagnostics.push(Diagnostic::new(
            "jvm.class.trailing_bytes",
            format!(
                "{} byte(s) follow the class-file attributes",
                reader.remaining()
            ),
            Some(reader.offset()),
        ));
    }

    let class = ClassFile {
        minor_version,
        major_version,
        constant_pool,
        access_flags,
        this_class,
        super_class,
        interfaces,
        fields,
        methods,
        attributes,
        diagnostics,
    };
    // Resolve the header now: a class whose own name or superclass does not
    // resolve is not usable, and a bad index here is cheaper to report early.
    class.name()?;
    class.super_name()?;
    for index in &class.interfaces {
        class.class_name(*index)?;
    }
    Ok(class)
}

fn parse_constant_pool(
    reader: &mut Reader<'_>,
    decoded_limit: usize,
) -> Result<Vec<Constant>, JvmError> {
    let count = reader.u2()? as usize;
    if count == 0 {
        return Err(JvmError::BadConstantPool {
            reason: "count is zero; index zero is reserved".into(),
        });
    }
    if count > MAX_CP_ENTRIES {
        return Err(JvmError::TooManyEntries {
            what: "constant pool",
            count,
            max: MAX_CP_ENTRIES,
        });
    }
    // Every entry is at least one byte, so a count larger than the bytes left
    // cannot be satisfied. Check before reserving the vector.
    if count - 1 > reader.remaining() {
        return Err(JvmError::Truncated {
            offset: reader.offset(),
            needed: count - 1,
            available: reader.remaining(),
        });
    }
    let mut pool = Vec::with_capacity(count);
    pool.push(Constant::Unusable);
    let mut decoded_bytes = 0;
    while pool.len() < count {
        let tag = reader.u1()?;
        let constant = match tag {
            1 => {
                let length = reader.u2()? as usize;
                let bytes = reader.take(length)?;
                let decoded = decode_mutf8(bytes);
                decoded_bytes += decoded.len();
                if decoded_bytes > decoded_limit {
                    return Err(JvmError::ResourceLimit {
                        resource: "decoded JVM constant-pool text",
                        limit: decoded_limit,
                    });
                }
                Constant::Utf8(decoded)
            }
            3 => Constant::Integer(reader.i4()?),
            4 => Constant::Float(f32::from_bits(reader.u4()?)),
            5 => {
                let value =
                    Constant::Long(((reader.u4()? as u64) << 32 | reader.u4()? as u64) as i64);
                pool.push(value);
                pool.push(Constant::Unusable);
                continue;
            }
            6 => {
                let value = Constant::Double(f64::from_bits(
                    (reader.u4()? as u64) << 32 | reader.u4()? as u64,
                ));
                pool.push(value);
                pool.push(Constant::Unusable);
                continue;
            }
            7 => Constant::Class(reader.u2()?),
            8 => Constant::String(reader.u2()?),
            9 => Constant::Fieldref {
                class: reader.u2()?,
                name_and_type: reader.u2()?,
            },
            10 => Constant::Methodref {
                class: reader.u2()?,
                name_and_type: reader.u2()?,
            },
            11 => Constant::InterfaceMethodref {
                class: reader.u2()?,
                name_and_type: reader.u2()?,
            },
            12 => Constant::NameAndType {
                name: reader.u2()?,
                descriptor: reader.u2()?,
            },
            15 => Constant::MethodHandle {
                kind: reader.u1()?,
                reference: reader.u2()?,
            },
            16 => Constant::MethodType(reader.u2()?),
            17 => Constant::Dynamic {
                bootstrap: reader.u2()?,
                name_and_type: reader.u2()?,
            },
            18 => Constant::InvokeDynamic {
                bootstrap: reader.u2()?,
                name_and_type: reader.u2()?,
            },
            19 => Constant::Module(reader.u2()?),
            20 => Constant::Package(reader.u2()?),
            _ => {
                return Err(JvmError::BadConstantTag {
                    index: pool.len() as u16,
                    tag,
                });
            }
        };
        pool.push(constant);
    }
    if pool.len() != count {
        return Err(JvmError::BadConstantPool {
            reason: "a long or double occupies the last index".into(),
        });
    }
    Ok(pool)
}

fn parse_members(
    reader: &mut Reader<'_>,
    pool: &[Constant],
    diagnostics: &mut Vec<Diagnostic>,
) -> Result<Vec<Member>, JvmError> {
    let count = reader.u2()? as usize;
    // access_flags, name_index, descriptor_index, attributes_count.
    if count > reader.remaining() / 8 {
        return Err(JvmError::Truncated {
            offset: reader.offset(),
            needed: count.saturating_mul(8),
            available: reader.remaining(),
        });
    }
    let mut members = Vec::with_capacity(count);
    for _ in 0..count {
        let access_flags = reader.u2()?;
        let name_index = reader.u2()?;
        let descriptor_index = reader.u2()?;
        utf8_at(pool, name_index)?;
        utf8_at(pool, descriptor_index)?;
        let attributes = attrs::parse_attributes(reader, pool, 0, diagnostics)?;
        members.push(Member {
            access_flags,
            name_index,
            descriptor_index,
            attributes,
        });
    }
    Ok(members)
}

pub(crate) fn utf8_at(pool: &[Constant], index: u16) -> Result<&str, JvmError> {
    match pool.get(index as usize) {
        Some(Constant::Utf8(value)) => Ok(value),
        Some(other) => Err(JvmError::WrongConstant {
            index,
            expected: "Utf8",
            found: other.tag_name(),
        }),
        None => Err(JvmError::BadConstantPoolIndex { index }),
    }
}

/// Decode the class file's modified UTF-8. Invalid sequences become U+FFFD;
/// a parser must not fail on a hostile string, and the report says nothing
/// about the original bytes.
pub(crate) fn decode_mutf8(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        let first = bytes[index];
        if first < 0x80 {
            out.push(first as char);
            index += 1;
            continue;
        }
        let (unit, length) =
            if first & 0xE0 == 0xC0 && index + 1 < bytes.len() && bytes[index + 1] & 0xC0 == 0x80 {
                (
                    (((first & 0x1F) as u32) << 6) | (bytes[index + 1] & 0x3F) as u32,
                    2,
                )
            } else if first & 0xF0 == 0xE0
                && index + 2 < bytes.len()
                && bytes[index + 1] & 0xC0 == 0x80
                && bytes[index + 2] & 0xC0 == 0x80
            {
                (
                    (((first & 0x0F) as u32) << 12)
                        | (((bytes[index + 1] & 0x3F) as u32) << 6)
                        | (bytes[index + 2] & 0x3F) as u32,
                    3,
                )
            } else {
                out.push('\u{FFFD}');
                index += 1;
                continue;
            };
        index += length;
        if (0xD800..=0xDBFF).contains(&unit) {
            let low = if index + 2 < bytes.len()
                && bytes[index] & 0xF0 == 0xE0
                && bytes[index + 1] & 0xC0 == 0x80
                && bytes[index + 2] & 0xC0 == 0x80
            {
                Some(
                    (((bytes[index] & 0x0F) as u32) << 12)
                        | (((bytes[index + 1] & 0x3F) as u32) << 6)
                        | (bytes[index + 2] & 0x3F) as u32,
                )
            } else {
                None
            };
            match low {
                Some(low) if (0xDC00..=0xDFFF).contains(&low) => {
                    let code = 0x1_0000 + ((unit - 0xD800) << 10) + (low - 0xDC00);
                    out.push(char::from_u32(code).unwrap_or('\u{FFFD}'));
                    index += 3;
                }
                _ => out.push('\u{FFFD}'),
            }
        } else if (0xDC00..=0xDFFF).contains(&unit) {
            out.push('\u{FFFD}');
        } else {
            out.push(char::from_u32(unit).unwrap_or('\u{FFFD}'));
        }
    }
    out
}

/// A human-readable Java version for a class-file major version.
pub fn version_name(major: u16) -> &'static str {
    match major {
        45 => "1.1",
        46 => "1.2",
        47 => "1.3",
        48 => "1.4",
        49 => "5",
        50 => "6",
        51 => "7",
        52 => "8",
        53 => "9",
        54 => "10",
        55 => "11",
        56 => "12",
        57 => "13",
        58 => "14",
        59 => "15",
        60 => "16",
        61 => "17",
        62 => "18",
        63 => "19",
        64 => "20",
        65 => "21",
        66 => "22",
        67 => "23",
        68 => "24",
        69 => "25",
        _ => "unknown",
    }
}

/// Whether the pinned toolchain emits this version and the reader claims it.
pub fn version_supported(major: u16) -> bool {
    (MIN_MAJOR..=SUPPORTED_MAX_MAJOR).contains(&major)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constant_pool_charges_decoded_string_bytes() {
        // Two valid modified UTF-8 entries. C0 80 encodes one decoded NUL.
        let bytes = [0, 3, 1, 0, 2, b'A', b'B', 1, 0, 2, 0xc0, 0x80];
        let pool = parse_constant_pool(&mut Reader::new(&bytes), 3).unwrap();
        assert_eq!(utf8_at(&pool, 2).unwrap(), "\0");
        assert!(matches!(
            parse_constant_pool(&mut Reader::new(&bytes), 2),
            Err(JvmError::ResourceLimit { limit: 2, .. })
        ));
    }

    /// A minimal class whose constant pool is `pool` (raw entry bytes) and
    /// whose `this_class` points at the given index. The class has no fields,
    /// methods, or attributes.
    fn class_with_pool(pool: &[u8], count: u16, this_class: u16) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&MAGIC.to_be_bytes());
        bytes.extend_from_slice(&0u16.to_be_bytes());
        bytes.extend_from_slice(&52u16.to_be_bytes());
        bytes.extend_from_slice(&count.to_be_bytes());
        bytes.extend_from_slice(pool);
        bytes.extend_from_slice(&0x0021u16.to_be_bytes());
        bytes.extend_from_slice(&this_class.to_be_bytes());
        bytes.extend_from_slice(&0u16.to_be_bytes());
        bytes.extend_from_slice(&0u16.to_be_bytes());
        bytes.extend_from_slice(&0u16.to_be_bytes());
        bytes.extend_from_slice(&0u16.to_be_bytes());
        bytes.extend_from_slice(&0u16.to_be_bytes());
        bytes
    }

    /// A pool with one Utf8 and one Class entry pointing at it. Returns the
    /// bytes and the index of the Class entry.
    fn pool_with_class(name: &[u8]) -> (Vec<u8>, u16, u16) {
        let mut pool = Vec::new();
        pool.push(1); // Utf8
        pool.extend_from_slice(&(name.len() as u16).to_be_bytes());
        pool.extend_from_slice(name);
        pool.push(7); // Class
        pool.extend_from_slice(&1u16.to_be_bytes());
        (pool, 3, 2)
    }

    #[test]
    fn decodes_ascii_nul_and_surrogate_pairs() {
        assert_eq!(decode_mutf8(b"hello"), "hello");
        assert_eq!(decode_mutf8(&[0xC0, 0x80]), "\0");
        assert_eq!(decode_mutf8(&[0xC3, 0xA9]), "é");
        assert_eq!(
            decode_mutf8(&[0xED, 0xA0, 0xBD, 0xED, 0xB8, 0x80]),
            "\u{1F600}"
        );
        assert_eq!(decode_mutf8(&[0xFF]), "\u{FFFD}");
    }

    #[test]
    fn long_and_double_take_two_slots() {
        let mut pool = Vec::new();
        pool.push(5); // Long
        pool.extend_from_slice(&123i64.to_be_bytes());
        pool.push(1); // Utf8 "L"
        pool.extend_from_slice(&1u16.to_be_bytes());
        pool.push(b'L');
        pool.push(7); // Class
        pool.extend_from_slice(&3u16.to_be_bytes());
        let bytes = class_with_pool(&pool, 5, 4);
        let class = parse(&bytes).unwrap();
        assert_eq!(class.constant_pool.len(), 5);
        assert_eq!(class.constant_pool[1], Constant::Long(123));
        assert_eq!(class.constant_pool[2], Constant::Unusable);
        assert_eq!(class.constant_pool[3], Constant::Utf8("L".into()));
        assert_eq!(class.constant_pool[4], Constant::Class(3));
        assert_eq!(class.name().unwrap(), "L");
    }

    #[test]
    fn unknown_major_version_is_listed_with_a_diagnostic() {
        let (pool, count, this_class) = pool_with_class(b"X");
        let mut bytes = class_with_pool(&pool, count, this_class);
        bytes[6..8].copy_from_slice(&99u16.to_be_bytes());
        let class = parse(&bytes).unwrap();
        assert_eq!(class.major_version, 99);
        assert!(
            class
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "jvm.version.unknown")
        );
        assert_eq!(class.name().unwrap(), "X");
    }

    #[test]
    fn bad_magic_and_truncation_are_typed() {
        assert!(matches!(
            parse(b"\x00\x00\x00\x00"),
            Err(JvmError::BadMagic { .. })
        ));
        assert!(matches!(parse(&[]), Err(JvmError::Truncated { .. })));
        assert!(matches!(
            parse(&MAGIC.to_be_bytes()),
            Err(JvmError::Truncated { .. })
        ));
    }

    #[test]
    fn every_constant_tag_parses() {
        let mut pool = Vec::new();
        let utf8 = |pool: &mut Vec<u8>, text: &[u8]| {
            pool.push(1);
            pool.extend_from_slice(&(text.len() as u16).to_be_bytes());
            pool.extend_from_slice(text);
        };
        let u2 = |pool: &mut Vec<u8>, value: u16| {
            pool.extend_from_slice(&value.to_be_bytes());
        };
        utf8(&mut pool, b"a"); // 1
        utf8(&mut pool, b"I"); // 2
        utf8(&mut pool, b"()V"); // 3
        pool.push(3); // 4 Integer
        pool.extend_from_slice(&7i32.to_be_bytes());
        pool.push(4); // 5 Float
        pool.extend_from_slice(&1.5f32.to_bits().to_be_bytes());
        pool.push(5); // 6-7 Long
        pool.extend_from_slice(&9i64.to_be_bytes());
        pool.push(6); // 8-9 Double
        pool.extend_from_slice(&2.5f64.to_bits().to_be_bytes());
        pool.push(7); // 10 Class -> "a"
        u2(&mut pool, 1);
        pool.push(8); // 11 String -> "a"
        u2(&mut pool, 1);
        pool.push(9); // 12 Fieldref
        u2(&mut pool, 10);
        u2(&mut pool, 15);
        pool.push(10); // 13 Methodref
        u2(&mut pool, 10);
        u2(&mut pool, 15);
        pool.push(11); // 14 InterfaceMethodref
        u2(&mut pool, 10);
        u2(&mut pool, 15);
        pool.push(12); // 15 NameAndType
        u2(&mut pool, 2);
        u2(&mut pool, 3);
        pool.push(15); // 16 MethodHandle
        pool.push(6);
        u2(&mut pool, 13);
        pool.push(16); // 17 MethodType
        u2(&mut pool, 3);
        pool.push(17); // 18 Dynamic
        u2(&mut pool, 0);
        u2(&mut pool, 15);
        pool.push(18); // 19 InvokeDynamic
        u2(&mut pool, 0);
        u2(&mut pool, 15);
        pool.push(19); // 20 Module -> "a"
        u2(&mut pool, 1);
        pool.push(20); // 21 Package -> "a"
        u2(&mut pool, 1);
        let bytes = class_with_pool(&pool, 22, 10);
        let class = parse(&bytes).unwrap();
        assert_eq!(class.constant_pool.len(), 22);
        assert_eq!(class.name().unwrap(), "a");
        assert_eq!(class.constant_pool[6], Constant::Long(9));
        assert_eq!(class.constant_pool[7], Constant::Unusable);
        assert!(matches!(class.constant_pool[8], Constant::Double(_)));
        assert!(matches!(
            class.constant_pool[14],
            Constant::InterfaceMethodref { .. }
        ));
        assert!(matches!(
            class.constant_pool[19],
            Constant::InvokeDynamic { .. }
        ));
        assert!(matches!(class.constant_pool[20], Constant::Module(1)));
        assert!(matches!(class.constant_pool[21], Constant::Package(1)));
    }
}
