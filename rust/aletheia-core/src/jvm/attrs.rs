//! Class-file attributes: `Code`, the debug tables, `StackMapTable`,
//! `BootstrapMethods`, `InnerClasses`, annotations, `Record`, and `NestHost`.
//!
//! Each attribute body is parsed inside its declared length and must consume
//! exactly that length. Attributes the milestone does not interpret are kept
//! as opaque lengths, so an unknown attribute never becomes an allocation.

use serde::Serialize;

use super::class::{Constant, MAX_CODE_BYTES, Reader, utf8_at};
use super::{JvmError, MAX_ANNOTATION_DEPTH, MAX_ATTRIBUTE_DEPTH};

const MAX_ATTRIBUTE_DIAGNOSTICS: usize = 256;

/// One stable diagnostic code and the bytes it concerns.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Diagnostic {
    pub code: &'static str,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<usize>,
}

impl Diagnostic {
    pub fn new(code: &'static str, message: String, offset: Option<usize>) -> Self {
        Self {
            code,
            message,
            offset,
        }
    }
}

/// One parsed attribute.
#[derive(Clone, Debug, PartialEq)]
pub struct Attribute {
    pub name_index: u16,
    pub data: AttrData,
}

/// The attributes this milestone interprets.
#[derive(Clone, Debug, PartialEq)]
pub enum AttrData {
    Code(Code),
    ConstantValue(u16),
    Exceptions(Vec<u16>),
    LineNumberTable(Vec<LineEntry>),
    LocalVariableTable(Vec<LocalVariable>),
    StackMapTable(StackMapTable),
    BootstrapMethods(Vec<BootstrapMethod>),
    InnerClasses(Vec<InnerClass>),
    Signature(u16),
    SourceFile(u16),
    RuntimeVisibleAnnotations(Vec<Annotation>),
    RuntimeInvisibleAnnotations(Vec<Annotation>),
    Record(Vec<RecordComponent>),
    NestHost(u16),
    /// An attribute kept as its declared length; nothing was allocated.
    Other {
        length: u32,
    },
}

/// A method body.
#[derive(Clone, Debug, PartialEq)]
pub struct Code {
    pub max_stack: u16,
    pub max_locals: u16,
    pub code: Vec<u8>,
    pub exceptions: Vec<ExceptionHandler>,
    pub attributes: Vec<Attribute>,
}

impl Code {
    pub fn line_numbers(&self) -> &[LineEntry] {
        self.attributes
            .iter()
            .find_map(|attribute| match &attribute.data {
                AttrData::LineNumberTable(entries) => Some(entries.as_slice()),
                _ => None,
            })
            .unwrap_or(&[])
    }

    pub fn local_variables(&self) -> &[LocalVariable] {
        self.attributes
            .iter()
            .find_map(|attribute| match &attribute.data {
                AttrData::LocalVariableTable(entries) => Some(entries.as_slice()),
                _ => None,
            })
            .unwrap_or(&[])
    }

    pub fn stack_map_entries(&self) -> Option<usize> {
        self.attributes
            .iter()
            .find_map(|attribute| match &attribute.data {
                AttrData::StackMapTable(table) => Some(table.entries.len()),
                _ => None,
            })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct ExceptionHandler {
    pub start_pc: u16,
    pub end_pc: u16,
    pub handler_pc: u16,
    pub catch_type: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct LineEntry {
    pub start_pc: u16,
    pub line: u16,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalVariable {
    pub start_pc: u16,
    pub length: u16,
    pub name_index: u16,
    pub descriptor_index: u16,
    pub slot: u16,
}

#[derive(Clone, Debug, PartialEq)]
pub struct StackMapTable {
    pub entries: Vec<StackMapFrame>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct StackMapFrame {
    pub offset_delta: u16,
    pub kind: StackMapKind,
}

#[derive(Clone, Debug, PartialEq)]
pub enum StackMapKind {
    Same,
    SameLocals1(VerificationType),
    Chop(u8),
    Append(Vec<VerificationType>),
    Full {
        locals: Vec<VerificationType>,
        stack: Vec<VerificationType>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VerificationType {
    Top,
    Integer,
    Float,
    Long,
    Double,
    Null,
    UninitializedThis,
    Object(u16),
    Uninitialized(u16),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BootstrapMethod {
    pub method_ref: u16,
    pub arguments: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InnerClass {
    pub inner_class_info_index: u16,
    pub outer_class_info_index: u16,
    pub inner_name_index: u16,
    pub access_flags: u16,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Annotation {
    pub type_index: u16,
    pub elements: Vec<(u16, ElementValue)>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum ElementValue {
    Const(u16),
    Enum { type_index: u16, name_index: u16 },
    Class(u16),
    Annotation(Box<Annotation>),
    Array(Vec<ElementValue>),
}

#[derive(Clone, Debug, PartialEq)]
pub struct RecordComponent {
    pub name_index: u16,
    pub descriptor_index: u16,
    pub attributes: Vec<Attribute>,
}

/// Parse an attribute table. `depth` counts nested attribute bodies; the
/// limit is checked before any body is entered.
pub(crate) fn parse_attributes(
    reader: &mut Reader<'_>,
    pool: &[Constant],
    depth: u8,
    diagnostics: &mut Vec<Diagnostic>,
) -> Result<Vec<Attribute>, JvmError> {
    if depth > MAX_ATTRIBUTE_DEPTH {
        return Err(JvmError::AttributeDepth { depth });
    }
    let count = reader.u2()? as usize;
    // attribute_name_index (2) + attribute_length (4).
    if count > reader.remaining() / 6 {
        return Err(JvmError::Truncated {
            offset: reader.offset(),
            needed: count.saturating_mul(6),
            available: reader.remaining(),
        });
    }
    let mut attributes = Vec::with_capacity(count);
    for _ in 0..count {
        let name_index = reader.u2()?;
        let name = utf8_at(pool, name_index)?;
        let length = reader.u4()?;
        let length = usize::try_from(length).map_err(|_| JvmError::AttributeTooLarge { length })?;
        let mut body = reader.sub(length)?;
        let offset = body.offset();
        let parsed =
            parse_one(name, &mut body, pool, depth, length, diagnostics).and_then(|data| {
                body.finish(name)?;
                Ok(data)
            });
        let data = match parsed {
            Ok(data) => data,
            Err(error)
                if matches!(
                    name,
                    "RuntimeVisibleAnnotations" | "RuntimeInvisibleAnnotations"
                ) =>
            {
                if diagnostics.len() < MAX_ATTRIBUTE_DIAGNOSTICS {
                    diagnostics.push(Diagnostic::new(
                        "jvm.attribute.annotation",
                        format!("{name}: {error}"),
                        Some(offset),
                    ));
                } else if diagnostics.len() == MAX_ATTRIBUTE_DIAGNOSTICS {
                    diagnostics.push(Diagnostic::new(
                        "jvm.attribute.diagnostics_limit",
                        "Further annotation diagnostics omitted".into(),
                        Some(offset),
                    ));
                }
                AttrData::Other {
                    length: length as u32,
                }
            }
            Err(error) => return Err(error),
        };
        attributes.push(Attribute { name_index, data });
    }
    Ok(attributes)
}

fn parse_one(
    name: &str,
    reader: &mut Reader<'_>,
    pool: &[Constant],
    depth: u8,
    declared_length: usize,
    diagnostics: &mut Vec<Diagnostic>,
) -> Result<AttrData, JvmError> {
    Ok(match name {
        "Code" => AttrData::Code(parse_code(reader, pool, depth, diagnostics)?),
        "ConstantValue" => AttrData::ConstantValue(reader.u2()?),
        "Exceptions" => AttrData::Exceptions(parse_u2_table(reader)?),
        "LineNumberTable" => AttrData::LineNumberTable(parse_line_numbers(reader)?),
        "LocalVariableTable" => AttrData::LocalVariableTable(parse_local_variables(reader, pool)?),
        "StackMapTable" => AttrData::StackMapTable(parse_stack_map(reader)?),
        "BootstrapMethods" => AttrData::BootstrapMethods(parse_bootstrap_methods(reader)?),
        "InnerClasses" => AttrData::InnerClasses(parse_inner_classes(reader)?),
        "Signature" => AttrData::Signature(reader.u2()?),
        "SourceFile" => AttrData::SourceFile(reader.u2()?),
        "RuntimeVisibleAnnotations" => {
            AttrData::RuntimeVisibleAnnotations(parse_annotations(reader)?)
        }
        "RuntimeInvisibleAnnotations" => {
            AttrData::RuntimeInvisibleAnnotations(parse_annotations(reader)?)
        }
        "Record" => AttrData::Record(parse_record(reader, pool, depth, diagnostics)?),
        "NestHost" => AttrData::NestHost(reader.u2()?),
        _ => {
            reader.skip_all();
            AttrData::Other {
                length: declared_length as u32,
            }
        }
    })
}

fn parse_code(
    reader: &mut Reader<'_>,
    pool: &[Constant],
    depth: u8,
    diagnostics: &mut Vec<Diagnostic>,
) -> Result<Code, JvmError> {
    let max_stack = reader.u2()?;
    let max_locals = reader.u2()?;
    let code_length = reader.u4()? as usize;
    if code_length > MAX_CODE_BYTES {
        return Err(JvmError::CodeTooLarge {
            length: code_length,
        });
    }
    let code = reader.take(code_length)?.to_vec();
    let exception_count = reader.u2()? as usize;
    if exception_count > reader.remaining() / 8 {
        return Err(JvmError::Truncated {
            offset: reader.offset(),
            needed: exception_count.saturating_mul(8),
            available: reader.remaining(),
        });
    }
    let mut exceptions = Vec::with_capacity(exception_count);
    for _ in 0..exception_count {
        exceptions.push(ExceptionHandler {
            start_pc: reader.u2()?,
            end_pc: reader.u2()?,
            handler_pc: reader.u2()?,
            catch_type: reader.u2()?,
        });
    }
    let attributes = parse_attributes(reader, pool, depth + 1, diagnostics)?;
    Ok(Code {
        max_stack,
        max_locals,
        code,
        exceptions,
        attributes,
    })
}

fn parse_u2_table(reader: &mut Reader<'_>) -> Result<Vec<u16>, JvmError> {
    let count = reader.u2()? as usize;
    if count > reader.remaining() / 2 {
        return Err(JvmError::Truncated {
            offset: reader.offset(),
            needed: count.saturating_mul(2),
            available: reader.remaining(),
        });
    }
    let mut values = Vec::with_capacity(count);
    for _ in 0..count {
        values.push(reader.u2()?);
    }
    Ok(values)
}

fn parse_line_numbers(reader: &mut Reader<'_>) -> Result<Vec<LineEntry>, JvmError> {
    let count = reader.u2()? as usize;
    if count > reader.remaining() / 4 {
        return Err(JvmError::Truncated {
            offset: reader.offset(),
            needed: count.saturating_mul(4),
            available: reader.remaining(),
        });
    }
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        entries.push(LineEntry {
            start_pc: reader.u2()?,
            line: reader.u2()?,
        });
    }
    Ok(entries)
}

fn parse_local_variables(
    reader: &mut Reader<'_>,
    pool: &[Constant],
) -> Result<Vec<LocalVariable>, JvmError> {
    let count = reader.u2()? as usize;
    if count > reader.remaining() / 10 {
        return Err(JvmError::Truncated {
            offset: reader.offset(),
            needed: count.saturating_mul(10),
            available: reader.remaining(),
        });
    }
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let start_pc = reader.u2()?;
        let length = reader.u2()?;
        let name_index = reader.u2()?;
        let descriptor_index = reader.u2()?;
        let slot = reader.u2()?;
        utf8_at(pool, name_index)?;
        utf8_at(pool, descriptor_index)?;
        entries.push(LocalVariable {
            start_pc,
            length,
            name_index,
            descriptor_index,
            slot,
        });
    }
    Ok(entries)
}

fn parse_stack_map(reader: &mut Reader<'_>) -> Result<StackMapTable, JvmError> {
    let count = reader.u2()? as usize;
    // Every frame is at least one byte.
    if count > reader.remaining() {
        return Err(JvmError::Truncated {
            offset: reader.offset(),
            needed: count,
            available: reader.remaining(),
        });
    }
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let frame_type = reader.u1()?;
        let frame = match frame_type {
            0..=63 => StackMapFrame {
                offset_delta: u16::from(frame_type),
                kind: StackMapKind::Same,
            },
            64..=127 => StackMapFrame {
                offset_delta: u16::from(frame_type - 64),
                kind: StackMapKind::SameLocals1(verification_type(reader)?),
            },
            247 => StackMapFrame {
                offset_delta: reader.u2()?,
                kind: StackMapKind::SameLocals1(verification_type(reader)?),
            },
            248..=250 => StackMapFrame {
                offset_delta: reader.u2()?,
                kind: StackMapKind::Chop(251 - frame_type),
            },
            251 => StackMapFrame {
                offset_delta: reader.u2()?,
                kind: StackMapKind::Same,
            },
            252..=254 => {
                let offset_delta = reader.u2()?;
                let count = usize::from(frame_type - 251);
                let mut locals = Vec::with_capacity(count);
                for _ in 0..count {
                    locals.push(verification_type(reader)?);
                }
                StackMapFrame {
                    offset_delta,
                    kind: StackMapKind::Append(locals),
                }
            }
            255 => {
                let offset_delta = reader.u2()?;
                let locals = parse_verification_types(reader)?;
                let stack = parse_verification_types(reader)?;
                StackMapFrame {
                    offset_delta,
                    kind: StackMapKind::Full { locals, stack },
                }
            }
            _ => return Err(JvmError::BadStackMapFrame { frame_type }),
        };
        entries.push(frame);
    }
    Ok(StackMapTable { entries })
}

fn parse_verification_types(reader: &mut Reader<'_>) -> Result<Vec<VerificationType>, JvmError> {
    let count = reader.u2()? as usize;
    if count > reader.remaining() {
        return Err(JvmError::Truncated {
            offset: reader.offset(),
            needed: count,
            available: reader.remaining(),
        });
    }
    let mut types = Vec::with_capacity(count);
    for _ in 0..count {
        types.push(verification_type(reader)?);
    }
    Ok(types)
}

fn verification_type(reader: &mut Reader<'_>) -> Result<VerificationType, JvmError> {
    Ok(match reader.u1()? {
        0 => VerificationType::Top,
        1 => VerificationType::Integer,
        2 => VerificationType::Float,
        3 => VerificationType::Long,
        4 => VerificationType::Double,
        5 => VerificationType::Null,
        6 => VerificationType::UninitializedThis,
        7 => VerificationType::Object(reader.u2()?),
        8 => VerificationType::Uninitialized(reader.u2()?),
        tag => return Err(JvmError::BadVerificationType { tag }),
    })
}

fn parse_bootstrap_methods(reader: &mut Reader<'_>) -> Result<Vec<BootstrapMethod>, JvmError> {
    let count = reader.u2()? as usize;
    // bootstrap_method_ref (2) + num_bootstrap_arguments (2).
    if count > reader.remaining() / 4 {
        return Err(JvmError::Truncated {
            offset: reader.offset(),
            needed: count.saturating_mul(4),
            available: reader.remaining(),
        });
    }
    let mut methods = Vec::with_capacity(count);
    for _ in 0..count {
        let method_ref = reader.u2()?;
        let argument_count = reader.u2()? as usize;
        if argument_count > reader.remaining() / 2 {
            return Err(JvmError::Truncated {
                offset: reader.offset(),
                needed: argument_count.saturating_mul(2),
                available: reader.remaining(),
            });
        }
        for _ in 0..argument_count {
            reader.u2()?;
        }
        methods.push(BootstrapMethod {
            method_ref,
            arguments: argument_count,
        });
    }
    Ok(methods)
}

fn parse_inner_classes(reader: &mut Reader<'_>) -> Result<Vec<InnerClass>, JvmError> {
    let count = reader.u2()? as usize;
    if count > reader.remaining() / 8 {
        return Err(JvmError::Truncated {
            offset: reader.offset(),
            needed: count.saturating_mul(8),
            available: reader.remaining(),
        });
    }
    let mut classes = Vec::with_capacity(count);
    for _ in 0..count {
        classes.push(InnerClass {
            inner_class_info_index: reader.u2()?,
            outer_class_info_index: reader.u2()?,
            inner_name_index: reader.u2()?,
            access_flags: reader.u2()?,
        });
    }
    Ok(classes)
}

fn parse_annotations(reader: &mut Reader<'_>) -> Result<Vec<Annotation>, JvmError> {
    let count = reader.u2()? as usize;
    if count > reader.remaining() / 4 {
        return Err(JvmError::Truncated {
            offset: reader.offset(),
            needed: count.saturating_mul(4),
            available: reader.remaining(),
        });
    }
    let mut annotations = Vec::with_capacity(count);
    for _ in 0..count {
        annotations.push(parse_annotation(reader, 0)?);
    }
    Ok(annotations)
}

fn parse_annotation(reader: &mut Reader<'_>, depth: u8) -> Result<Annotation, JvmError> {
    if depth > MAX_ANNOTATION_DEPTH {
        return Err(JvmError::AnnotationDepth { depth });
    }
    let type_index = reader.u2()?;
    let count = reader.u2()? as usize;
    // element_name_index (2) + a one-byte value tag.
    if count > reader.remaining() / 3 {
        return Err(JvmError::Truncated {
            offset: reader.offset(),
            needed: count.saturating_mul(3),
            available: reader.remaining(),
        });
    }
    let mut elements = Vec::with_capacity(count);
    for _ in 0..count {
        let name = reader.u2()?;
        let value = parse_element_value(reader, depth + 1)?;
        elements.push((name, value));
    }
    Ok(Annotation {
        type_index,
        elements,
    })
}

fn parse_element_value(reader: &mut Reader<'_>, depth: u8) -> Result<ElementValue, JvmError> {
    if depth > MAX_ANNOTATION_DEPTH {
        return Err(JvmError::AnnotationDepth { depth });
    }
    Ok(match reader.u1()? {
        b'B' | b'C' | b'D' | b'F' | b'I' | b'J' | b'S' | b'Z' | b's' => {
            ElementValue::Const(reader.u2()?)
        }
        b'e' => ElementValue::Enum {
            type_index: reader.u2()?,
            name_index: reader.u2()?,
        },
        b'c' => ElementValue::Class(reader.u2()?),
        b'@' => ElementValue::Annotation(Box::new(parse_annotation(reader, depth + 1)?)),
        b'[' => {
            let count = reader.u2()? as usize;
            if count > reader.remaining() / 3 {
                return Err(JvmError::Truncated {
                    offset: reader.offset(),
                    needed: count.saturating_mul(3),
                    available: reader.remaining(),
                });
            }
            let mut values = Vec::with_capacity(count);
            for _ in 0..count {
                values.push(parse_element_value(reader, depth + 1)?);
            }
            ElementValue::Array(values)
        }
        tag => return Err(JvmError::BadAnnotationTag { tag }),
    })
}

fn parse_record(
    reader: &mut Reader<'_>,
    pool: &[Constant],
    depth: u8,
    diagnostics: &mut Vec<Diagnostic>,
) -> Result<Vec<RecordComponent>, JvmError> {
    let count = reader.u2()? as usize;
    // name (2) + descriptor (2) + attributes_count (2).
    if count > reader.remaining() / 6 {
        return Err(JvmError::Truncated {
            offset: reader.offset(),
            needed: count.saturating_mul(6),
            available: reader.remaining(),
        });
    }
    let mut components = Vec::with_capacity(count);
    for _ in 0..count {
        let name_index = reader.u2()?;
        let descriptor_index = reader.u2()?;
        let attributes = parse_attributes(reader, pool, depth + 1, diagnostics)?;
        utf8_at(pool, name_index)?;
        utf8_at(pool, descriptor_index)?;
        components.push(RecordComponent {
            name_index,
            descriptor_index,
            attributes,
        });
    }
    Ok(components)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jvm::class::{self, MAGIC};

    /// Header plus constant pool for a class named `name`, with `this_class`
    /// pointing at the Class entry. The caller appends fields, methods, and
    /// attributes after the returned bytes.
    fn class_prefix(name: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&MAGIC.to_be_bytes());
        bytes.extend_from_slice(&0u16.to_be_bytes());
        bytes.extend_from_slice(&52u16.to_be_bytes());
        // #1 Utf8 name, #2 Utf8 "C", #3 Class -> #2. this_class = 3.
        bytes.extend_from_slice(&4u16.to_be_bytes());
        bytes.push(1);
        bytes.extend_from_slice(&(name.len() as u16).to_be_bytes());
        bytes.extend_from_slice(name);
        bytes.push(1);
        bytes.extend_from_slice(&1u16.to_be_bytes());
        bytes.push(b'C');
        bytes.push(7);
        bytes.extend_from_slice(&2u16.to_be_bytes());
        bytes
    }

    fn class_tail(this_class: u16) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&0x0021u16.to_be_bytes());
        bytes.extend_from_slice(&this_class.to_be_bytes());
        bytes.extend_from_slice(&0u16.to_be_bytes());
        bytes.extend_from_slice(&0u16.to_be_bytes());
        bytes.extend_from_slice(&0u16.to_be_bytes());
        bytes.extend_from_slice(&0u16.to_be_bytes());
        bytes
    }

    #[test]
    fn unknown_attribute_is_kept_by_length_only() {
        let mut bytes = class_prefix(b"X");
        bytes.extend(class_tail(3));
        bytes.extend_from_slice(&1u16.to_be_bytes()); // one attribute
        bytes.extend_from_slice(&1u16.to_be_bytes()); // name: Utf8 "X"
        bytes.extend_from_slice(&3u32.to_be_bytes());
        bytes.extend_from_slice(b"abc");
        let parsed = class::parse(&bytes).unwrap();
        assert_eq!(parsed.attributes.len(), 1);
        assert_eq!(parsed.utf8(parsed.attributes[0].name_index).unwrap(), "X");
        assert_eq!(parsed.attributes[0].data, AttrData::Other { length: 3 });
    }

    #[test]
    fn optional_annotation_error_keeps_the_class() {
        let mut bytes = class_prefix(b"RuntimeInvisibleAnnotations");
        bytes.extend(class_tail(3));
        bytes.extend_from_slice(&2u16.to_be_bytes());
        // A zero-annotation table with an additional byte in its declared body.
        bytes.extend_from_slice(&[0, 1, 0, 0, 0, 3, 0, 0, 0]);
        // Another independent attribute immediately follows the annotation.
        bytes.extend_from_slice(&[0, 2, 0, 0, 0, 0]);

        let class = class::parse(&bytes).unwrap();
        assert_eq!(class.attributes.len(), 2);
        assert_eq!(class.attributes[0].data, AttrData::Other { length: 3 });
        assert_eq!(class.attributes[1].data, AttrData::Other { length: 0 });
        let [diagnostic] = class.diagnostics.as_slice() else {
            panic!("expected one annotation diagnostic");
        };
        assert_eq!(diagnostic.code, "jvm.attribute.annotation");
        assert!(diagnostic.offset.is_some());
    }

    #[test]
    fn annotation_depth_has_its_own_limit() {
        let mut reader = Reader::new(&[0, 1, 0, 0]);
        assert!(parse_annotation(&mut reader, MAX_ATTRIBUTE_DEPTH + 1).is_ok());
        let mut reader = Reader::new(&[0, 1, 0, 0]);
        assert!(matches!(
            parse_annotation(&mut reader, MAX_ANNOTATION_DEPTH + 1),
            Err(JvmError::AnnotationDepth { .. })
        ));
    }

    #[test]
    fn attribute_length_mismatch_is_rejected() {
        let mut bytes = class_prefix(b"Signature");
        bytes.extend(class_tail(3));
        bytes.extend_from_slice(&1u16.to_be_bytes()); // one attribute
        bytes.extend_from_slice(&1u16.to_be_bytes()); // name: Utf8 "Signature"
        bytes.extend_from_slice(&4u32.to_be_bytes());
        bytes.extend_from_slice(&[0, 1, 0, 0]); // a Signature body is two bytes
        assert!(matches!(
            class::parse(&bytes),
            Err(JvmError::AttributeLength { .. })
        ));
    }
}
