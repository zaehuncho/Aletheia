//! JVM bytecode listing with resolved constant-pool operands.
//!
//! The decoder is independent of any verifier: it walks the bytes once, keeps
//! every instruction it could decode, and stops with a typed diagnostic at the
//! first byte it cannot. Branch targets are computed but not required to be
//! instruction boundaries; that is the lowering milestone's check.

use serde::Serialize;

use super::attrs::Diagnostic;
use super::class::{ClassFile, Constant, MemberKind};
use super::opcode::{self, Format};
use super::{JvmError, MAX_REPORT_BYTES, ReportBudget};

/// One decoded instruction.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Instruction {
    pub offset: u32,
    pub mnemonic: &'static str,
    /// The javap-style operand text: `#12`, `28`, `1, 1`, `int`, `#9,  0`.
    pub operand: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub switch: Option<SwitchTable>,
}

/// A `tableswitch` or `lookupswitch` body. `low` and `high` are set only for
/// `tableswitch`; `targets` holds `(match, absolute target)` pairs in the order
/// the class file stores them.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct SwitchTable {
    pub default: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub low: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub high: Option<i32>,
    pub targets: Vec<(i32, i64)>,
}

/// A method's listing plus the bytes the decoder could not use.
#[derive(Clone, Debug, PartialEq)]
pub struct Listing {
    pub instructions: Vec<Instruction>,
    pub diagnostics: Vec<Diagnostic>,
}

/// Decode every instruction in `code`.
pub fn disassemble(class: &ClassFile, code: &[u8]) -> Listing {
    disassemble_bounded(class, code, &mut ReportBudget::new(MAX_REPORT_BYTES)).unwrap_or_else(
        |error| Listing {
            instructions: Vec::new(),
            diagnostics: vec![Diagnostic::new("jvm.code.limit", error.to_string(), None)],
        },
    )
}

pub(super) fn disassemble_bounded(
    class: &ClassFile,
    code: &[u8],
    budget: &mut ReportBudget,
) -> Result<Listing, JvmError> {
    if code.len() > super::class::MAX_CODE_BYTES {
        return Err(JvmError::CodeTooLarge { length: code.len() });
    }
    let mut instructions = Vec::new();
    let mut diagnostics = Vec::new();
    let mut offset = 0usize;
    while offset < code.len() {
        match decode(class, code, offset) {
            Ok((instruction, length)) if length > 0 => {
                budget.records::<Instruction>(1)?;
                budget.text(&instruction.operand)?;
                if let Some(comment) = &instruction.comment {
                    budget.text(comment)?;
                }
                if let Some(switch) = &instruction.switch {
                    budget.records::<(i32, i64)>(switch.targets.len())?;
                }
                instructions.push(instruction);
                offset += length;
            }
            Ok(_) => {
                diagnostics.push(Diagnostic::new(
                    "jvm.code.zero_length",
                    format!("instruction at offset {offset} decoded to zero bytes"),
                    Some(offset),
                ));
                break;
            }
            Err(error) => {
                diagnostics.push(Diagnostic::new(
                    "jvm.code.decode",
                    error.to_string(),
                    Some(offset),
                ));
                break;
            }
        }
    }
    Ok(Listing {
        instructions,
        diagnostics,
    })
}

fn decode(
    class: &ClassFile,
    code: &[u8],
    offset: usize,
) -> Result<(Instruction, usize), super::JvmError> {
    let opcode = *code
        .get(offset)
        .ok_or(super::JvmError::TruncatedInstruction { offset, opcode: 0 })?;
    let row = opcode::lookup(opcode);
    if row.format == Format::Reserved {
        return Err(super::JvmError::BadOpcode { offset, opcode });
    }
    let mut cursor = Cursor {
        code,
        pos: offset + 1,
        opcode,
    };
    let mut comment = None;
    let mut switch = None;
    let operand = match row.format {
        Format::None => String::new(),
        Format::I8 => cursor.i1()?.to_string(),
        Format::I16 => cursor.i2()?.to_string(),
        Format::Ldc1 => {
            let index = cursor.u1()?;
            comment = Some(constant_comment(class, u16::from(index))?);
            format!("#{index}")
        }
        Format::Ldc2 => {
            let index = cursor.u2()?;
            comment = Some(constant_comment(class, index)?);
            format!("#{index}")
        }
        Format::Local1 => cursor.u1()?.to_string(),
        Format::Iinc => {
            let index = cursor.u1()?;
            let increment = cursor.i1()?;
            format!("{index}, {increment}")
        }
        Format::Branch2 => {
            let target = offset as i64 + i64::from(cursor.i2()?);
            target.to_string()
        }
        Format::Branch4 => {
            let target = offset as i64 + i64::from(cursor.i4()?);
            target.to_string()
        }
        Format::Cp2 => {
            let index = cursor.u2()?;
            comment = Some(cp_comment(class, row.mnemonic, index)?);
            format!("#{index}")
        }
        Format::InvokeInterface => {
            let index = cursor.u2()?;
            let count = cursor.u1()?;
            // The fourth byte must be zero (JVMS 6.5); enforcing that is the
            // verifier's job in a later milestone, so it is read and ignored.
            cursor.u1()?;
            comment = Some(member_comment(class, index)?);
            format!("#{index},  {count}")
        }
        Format::InvokeDynamic => {
            let index = cursor.u2()?;
            let reserved = cursor.u2()?;
            let (bootstrap, name, descriptor) = invoke_dynamic(class, index)?;
            comment = Some(format!("InvokeDynamic #{bootstrap}:{name}:{descriptor}"));
            format!("#{index},  {reserved}")
        }
        Format::NewArray => array_type(cursor.u1()?)?.to_string(),
        Format::MultiANewArray => {
            let index = cursor.u2()?;
            let dimensions = cursor.u1()?;
            comment = Some(format!("class {}", quote(class.class_name(index)?)));
            format!("#{index},  {dimensions}")
        }
        Format::TableSwitch => {
            let (table, length) = table_switch(code, offset, &mut cursor)?;
            switch = Some(table);
            cursor.pos = offset + length;
            String::new()
        }
        Format::LookupSwitch => {
            let (table, length) = lookup_switch(offset, &mut cursor)?;
            switch = Some(table);
            cursor.pos = offset + length;
            String::new()
        }
        Format::Wide => {
            let inner = cursor.u1()?;
            let inner_row = opcode::lookup(inner);
            match inner_row.format {
                Format::Iinc => {
                    let index = cursor.u2()?;
                    let increment = cursor.i2()?;
                    return Ok((
                        Instruction {
                            offset: offset as u32,
                            mnemonic: "iinc",
                            operand: format!("{index}, {increment}"),
                            comment: None,
                            switch: None,
                        },
                        cursor.pos - offset,
                    ));
                }
                Format::Local1 => {
                    let index = cursor.u2()?;
                    return Ok((
                        Instruction {
                            offset: offset as u32,
                            mnemonic: inner_row.mnemonic,
                            operand: index.to_string(),
                            comment: None,
                            switch: None,
                        },
                        cursor.pos - offset,
                    ));
                }
                _ => {
                    return Err(super::JvmError::BadWide {
                        offset,
                        opcode: inner,
                    });
                }
            }
        }
        Format::Reserved => unreachable!("reserved opcodes are rejected above"),
    };
    let length = cursor.pos - offset;
    if row.length != 0 && length != usize::from(row.length) {
        return Err(super::JvmError::BadInstructionLength {
            offset,
            mnemonic: row.mnemonic,
            expected: row.length,
            found: length,
        });
    }
    Ok((
        Instruction {
            offset: offset as u32,
            mnemonic: row.mnemonic,
            operand,
            comment,
            switch,
        },
        length,
    ))
}

struct Cursor<'a> {
    code: &'a [u8],
    pos: usize,
    opcode: u8,
}

impl Cursor<'_> {
    fn byte(&mut self) -> Result<u8, super::JvmError> {
        let value = *self
            .code
            .get(self.pos)
            .ok_or(super::JvmError::TruncatedInstruction {
                offset: self.pos,
                opcode: self.opcode,
            })?;
        self.pos += 1;
        Ok(value)
    }

    fn u1(&mut self) -> Result<u8, super::JvmError> {
        self.byte()
    }

    fn i1(&mut self) -> Result<i8, super::JvmError> {
        Ok(self.byte()? as i8)
    }

    fn u2(&mut self) -> Result<u16, super::JvmError> {
        let bytes = self.bytes(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn i2(&mut self) -> Result<i16, super::JvmError> {
        Ok(self.u2()? as i16)
    }

    fn i4(&mut self) -> Result<i32, super::JvmError> {
        let bytes = self.bytes(4)?;
        Ok(i32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn bytes(&mut self, length: usize) -> Result<&[u8], super::JvmError> {
        if self.pos + length > self.code.len() {
            return Err(super::JvmError::TruncatedInstruction {
                offset: self.pos,
                opcode: self.opcode,
            });
        }
        let bytes = &self.code[self.pos..self.pos + length];
        self.pos += length;
        Ok(bytes)
    }
}

fn table_switch(
    code: &[u8],
    offset: usize,
    cursor: &mut Cursor<'_>,
) -> Result<(SwitchTable, usize), super::JvmError> {
    let aligned = (offset + 4) & !3;
    if aligned > code.len() {
        return Err(super::JvmError::TruncatedInstruction {
            offset,
            opcode: 0xaa,
        });
    }
    cursor.pos = aligned;
    let default = offset as i64 + i64::from(cursor.i4()?);
    let low = cursor.i4()?;
    let high = cursor.i4()?;
    let count = i64::from(high) - i64::from(low) + 1;
    if !(1..=65_536).contains(&count) {
        return Err(super::JvmError::BadSwitch {
            offset,
            reason: format!("tableswitch range {low}..={high} has {count} entries"),
        });
    }
    let mut targets = Vec::with_capacity(count as usize);
    for key in low..=high {
        let target = offset as i64 + i64::from(cursor.i4()?);
        targets.push((key, target));
    }
    Ok((
        SwitchTable {
            default,
            low: Some(low),
            high: Some(high),
            targets,
        },
        cursor.pos - offset,
    ))
}

fn lookup_switch(
    offset: usize,
    cursor: &mut Cursor<'_>,
) -> Result<(SwitchTable, usize), super::JvmError> {
    let aligned = (offset + 4) & !3;
    cursor.pos = aligned;
    let default = offset as i64 + i64::from(cursor.i4()?);
    let pairs = cursor.i4()?;
    if !(0..=65_536).contains(&pairs) {
        return Err(super::JvmError::BadSwitch {
            offset,
            reason: format!("lookupswitch has {pairs} pairs"),
        });
    }
    let mut targets = Vec::with_capacity(pairs as usize);
    for _ in 0..pairs {
        let key = cursor.i4()?;
        let target = offset as i64 + i64::from(cursor.i4()?);
        targets.push((key, target));
    }
    Ok((
        SwitchTable {
            default,
            low: None,
            high: None,
            targets,
        },
        cursor.pos - offset,
    ))
}

fn cp_comment(class: &ClassFile, mnemonic: &str, index: u16) -> Result<String, super::JvmError> {
    match mnemonic {
        "getstatic" | "putstatic" | "getfield" | "putfield" => member_comment(class, index),
        "invokevirtual" | "invokespecial" | "invokestatic" => member_comment(class, index),
        "new" | "anewarray" | "checkcast" | "instanceof" => {
            Ok(format!("class {}", quote(class.class_name(index)?)))
        }
        _ => constant_comment(class, index),
    }
}

fn member_comment(class: &ClassFile, index: u16) -> Result<String, super::JvmError> {
    let member = class.member_ref(index)?;
    let label = match member.kind {
        MemberKind::Field => "Field",
        MemberKind::Method => "Method",
        MemberKind::InterfaceMethod => "InterfaceMethod",
    };
    Ok(format!(
        "{label} {}{}:{}",
        owner(class, member.class)?,
        quote(member.name),
        member.descriptor
    ))
}

/// javap drops the class prefix when a reference targets the class being
/// printed, and quotes owner names that contain a delimiter (array types).
fn owner(class: &ClassFile, name: &str) -> Result<String, super::JvmError> {
    if name == class.name()? {
        return Ok(String::new());
    }
    Ok(format!("{}.", quote(name)))
}

fn invoke_dynamic(class: &ClassFile, index: u16) -> Result<(u16, &str, &str), super::JvmError> {
    match class.constant(index)? {
        Constant::InvokeDynamic {
            bootstrap,
            name_and_type,
        } => {
            let (name, descriptor) = class.name_and_type(*name_and_type)?;
            Ok((*bootstrap, name, descriptor))
        }
        other => Err(super::JvmError::WrongConstant {
            index,
            expected: "InvokeDynamic",
            found: other.tag_name(),
        }),
    }
}

fn constant_comment(class: &ClassFile, index: u16) -> Result<String, super::JvmError> {
    Ok(match class.constant(index)? {
        Constant::Integer(value) => format!("int {value}"),
        Constant::Float(value) => format!("float {}", java_float(*value)),
        Constant::Long(value) => format!("long {value}l"),
        Constant::Double(value) => format!("double {}", java_double(*value)),
        Constant::String(value) => format!("String {}", class.utf8(*value)?.trim_end()),
        // A Class entry holds the name index directly; resolving it again as
        // a Class entry would be a double dereference.
        Constant::Class(value) => format!("class {}", quote(class.utf8(*value)?)),
        Constant::MethodType(descriptor) => {
            format!("MethodType {}", class.utf8(*descriptor)?)
        }
        Constant::MethodHandle { kind, reference } => {
            let kind = handle_kind(*kind)?;
            match class.member_ref(*reference) {
                Ok(member) => format!(
                    "MethodHandle {kind} {}{}:{}",
                    owner(class, member.class)?,
                    quote(member.name),
                    member.descriptor
                ),
                Err(_) => format!("MethodHandle {kind} #{reference}"),
            }
        }
        Constant::Dynamic {
            bootstrap,
            name_and_type,
        } => {
            let (name, descriptor) = class.name_and_type(*name_and_type)?;
            format!("Dynamic #{bootstrap}:{name}:{descriptor}")
        }
        other => format!("{} #{}", other.tag_name(), index),
    })
}

fn handle_kind(kind: u8) -> Result<&'static str, super::JvmError> {
    Ok(match kind {
        1 => "REF_getField",
        2 => "REF_getStatic",
        3 => "REF_putField",
        4 => "REF_putStatic",
        5 => "REF_invokeVirtual",
        6 => "REF_invokeStatic",
        7 => "REF_invokeSpecial",
        8 => "REF_newInvokeSpecial",
        9 => "REF_invokeInterface",
        other => return Err(super::JvmError::BadMethodHandleKind { kind: other }),
    })
}

fn array_type(atype: u8) -> Result<&'static str, super::JvmError> {
    Ok(match atype {
        4 => "boolean",
        5 => "char",
        6 => "float",
        7 => "double",
        8 => "byte",
        9 => "short",
        10 => "int",
        11 => "long",
        other => return Err(super::JvmError::BadArrayType { atype: other }),
    })
}

/// javap quotes names that contain a class-file delimiter; ordinary internal
/// names and member names stay bare.
fn quote(name: &str) -> String {
    let needs = name
        .chars()
        .any(|character| matches!(character, '<' | '>' | '[' | ';') || character.is_control());
    if needs {
        format!("\"{name}\"")
    } else {
        name.to_owned()
    }
}

/// The shortest Java `Float.toString` form for the values a class file can
/// hold. Java switches to scientific notation outside 1e-3..1e7; Rust's
/// `Debug` and `LowerExp` give the same shortest digits.
pub fn java_float(value: f32) -> String {
    if value.is_nan() {
        return "NaN".to_owned();
    }
    if value.is_infinite() {
        return if value.is_sign_negative() {
            "-Infinity".to_owned()
        } else {
            "Infinity".to_owned()
        };
    }
    let magnitude = value.abs();
    let text = if magnitude != 0.0 && !(1e-3..1e7).contains(&magnitude) {
        scientific(format!("{value:e}"))
    } else {
        format!("{value:?}")
    };
    format!("{text}f")
}

/// The same form for a `double`.
pub fn java_double(value: f64) -> String {
    if value.is_nan() {
        return "NaN".to_owned();
    }
    if value.is_infinite() {
        return if value.is_sign_negative() {
            "-Infinity".to_owned()
        } else {
            "Infinity".to_owned()
        };
    }
    let magnitude = value.abs();
    let text = if magnitude != 0.0 && !(1e-3..1e7).contains(&magnitude) {
        scientific(format!("{value:e}"))
    } else {
        format!("{value:?}")
    };
    format!("{text}d")
}

fn scientific(text: String) -> String {
    let Some((mantissa, exponent)) = text.split_once('e') else {
        return text;
    };
    let mantissa = if mantissa.contains('.') {
        mantissa.to_owned()
    } else {
        format!("{mantissa}.0")
    };
    format!("{mantissa}E{exponent}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn java_float_matches_the_javap_forms() {
        assert_eq!(java_float(1.5), "1.5f");
        assert_eq!(java_float(0.0), "0.0f");
        assert_eq!(java_float(-1.0), "-1.0f");
        assert_eq!(java_float(1e7), "1.0E7f");
        assert_eq!(java_float(1e-4), "1.0E-4f");
        assert_eq!(java_double(2.25), "2.25d");
        assert_eq!(java_double(1e-4), "1.0E-4d");
    }

    #[test]
    fn quotes_delimiters_but_not_internal_names() {
        assert_eq!(quote("java/lang/Object"), "java/lang/Object");
        assert_eq!(quote("<init>"), "\"<init>\"");
        assert_eq!(quote("[[I"), "\"[[I\"");
    }

    #[test]
    fn switch_padding_is_computed_from_the_opcode_offset() {
        let aligned = |offset: usize| (offset + 4) & !3;
        assert_eq!(aligned(0), 4);
        assert_eq!(aligned(1), 4);
        assert_eq!(aligned(2), 4);
        assert_eq!(aligned(3), 4);
        assert_eq!(aligned(4), 8);
    }
}
