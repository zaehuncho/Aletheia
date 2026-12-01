//! JVM class-file reading and bytecode listing (suite plan T21-M1).
//!
//! Scope of this milestone: the class-file container (constant pool, fields,
//! methods, and the attributes later milestones consume), the opcode table, a
//! listing whose rows resolve constant-pool operands the way `javap -c -p -v`
//! does, and the `analyze --java` report for a single `.class` file.
//!
//! Not in scope: jars, DEX, APKs, lowering to `JavaFunction`, deobfuscation,
//! and external decompilers. A method is reported as a listing, never as
//! reconstructed Java.
//!
//! Every parser is bounded and checked: counts are compared with the bytes
//! that remain before a vector is reserved, nested attribute bodies are parsed
//! inside their declared length, and an unknown version is listed with
//! `jvm.version.unknown` instead of being claimed as verified.

pub mod attrs;
pub mod class;
pub mod disasm;
pub mod opcode;

use serde::Serialize;

pub use attrs::{Code, Diagnostic, ExceptionHandler, LineEntry, LocalVariable};
pub use class::{ClassFile, Constant, Member, MemberKind, MemberRef};
pub use disasm::{Instruction, Listing, SwitchTable};

/// Largest class file the reader accepts.
pub const MAX_CLASS_BYTES: usize = 64 * 1024 * 1024;
/// Deepest attribute nesting the reader follows.
pub const MAX_ATTRIBUTE_DEPTH: u8 = 8;
/// Deepest annotation value nesting the reader follows.
pub const MAX_ANNOTATION_DEPTH: u8 = 64;
/// Maximum aggregate UTF-8 bytes retained in the decoded constant pool.
pub const MAX_DECODED_UTF8_BYTES: usize = 16 * 1024 * 1024;
/// Maximum charged storage for Java report rows and their presentation text.
pub const MAX_REPORT_BYTES: usize = 16 * 1024 * 1024;
/// Version of the Java report envelope.
pub const REPORT_SCHEMA_VERSION: u32 = 1;

/// Every typed failure the class reader and listing can produce.
#[derive(Debug, thiserror::Error)]
pub enum JvmError {
    #[error("{resource} exceeds its {limit}-byte budget")]
    ResourceLimit {
        resource: &'static str,
        limit: usize,
    },

    #[error("class file is too large: {length} bytes (limit {MAX_CLASS_BYTES})")]
    ClassTooLarge { length: usize },

    #[error("bad class-file magic 0x{found:08x}; a class file starts with 0xcafebabe")]
    BadMagic { found: u32 },

    #[error(
        "class file is truncated at byte {offset}: needed {needed} byte(s), {available} available"
    )]
    Truncated {
        offset: usize,
        needed: usize,
        available: usize,
    },

    #[error("class-file major version {major} is older than the format's first version (45)")]
    UnsupportedVersion { major: u16 },

    #[error("constant pool is invalid: {reason}")]
    BadConstantPool { reason: String },

    #[error("constant-pool entry {index} has unknown tag {tag}")]
    BadConstantTag { index: u16, tag: u8 },

    #[error("{what} has {count} entries (limit {max})")]
    TooManyEntries {
        what: &'static str,
        count: usize,
        max: usize,
    },

    #[error("constant-pool index {index} is out of range")]
    BadConstantPoolIndex { index: u16 },

    #[error("constant-pool index {index} is {found}, not {expected}")]
    WrongConstant {
        index: u16,
        expected: &'static str,
        found: &'static str,
    },

    #[error("method code is {length} bytes (limit 65535)")]
    CodeTooLarge { length: usize },

    #[error("attribute nesting exceeds 8 levels (depth {depth})")]
    AttributeDepth { depth: u8 },

    #[error("annotation value nesting exceeds {MAX_ANNOTATION_DEPTH} levels (depth {depth})")]
    AnnotationDepth { depth: u8 },

    #[error("attribute {name} at byte {offset} leaves {remaining} byte(s) of its declared length")]
    AttributeLength {
        name: String,
        offset: usize,
        remaining: usize,
    },

    #[error("attribute length {length} does not fit in memory")]
    AttributeTooLarge { length: u32 },

    #[error("stack-map frame type {frame_type} is reserved")]
    BadStackMapFrame { frame_type: u8 },

    #[error("verification type tag {tag} is invalid")]
    BadVerificationType { tag: u8 },

    #[error("annotation element tag 0x{tag:02x} is invalid")]
    BadAnnotationTag { tag: u8 },

    #[error("opcode 0x{opcode:02x} at offset {offset} is reserved")]
    BadOpcode { offset: usize, opcode: u8 },

    #[error("instruction at offset {offset} (opcode 0x{opcode:02x}) is truncated")]
    TruncatedInstruction { offset: usize, opcode: u8 },

    #[error("instruction {mnemonic} at offset {offset} is {found} bytes, expected {expected}")]
    BadInstructionLength {
        offset: usize,
        mnemonic: &'static str,
        expected: u8,
        found: usize,
    },

    #[error("wide prefix at offset {offset} wraps invalid opcode 0x{opcode:02x}")]
    BadWide { offset: usize, opcode: u8 },

    #[error("switch at offset {offset} is invalid: {reason}")]
    BadSwitch { offset: usize, reason: String },

    #[error("method-handle reference kind {kind} is invalid")]
    BadMethodHandleKind { kind: u8 },

    #[error("newarray type {atype} is invalid")]
    BadArrayType { atype: u8 },
}

/// Which container a report describes. Only `Class` exists in this milestone.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum JavaKind {
    Class,
    Jar,
    Dex,
    Apk,
}

/// The `Report.java` document for one artifact.
#[derive(Clone, Debug, Serialize)]
pub struct JavaReport {
    pub schema_version: u32,
    pub artifact_sha256: String,
    pub kind: JavaKind,
    pub classes: Vec<JavaClass>,
    pub methods: Vec<JavaMethod>,
    pub external: Vec<ExternalRun>,
    pub android: Option<serde_json::Value>,
    pub diagnostics: Vec<Diagnostic>,
}

/// One class in the inventory.
#[derive(Clone, Debug, Serialize)]
pub struct JavaClass {
    pub name: String,
    pub major_version: u16,
    pub version: &'static str,
    pub access_flags: u16,
    pub access: Vec<&'static str>,
    pub super_name: Option<String>,
    pub interfaces: Vec<String>,
    pub fields: Vec<JavaField>,
    pub methods: Vec<JavaMethodInfo>,
}

#[derive(Clone, Debug, Serialize)]
pub struct JavaField {
    pub name: String,
    pub descriptor: String,
    pub access_flags: u16,
    pub access: Vec<&'static str>,
}

#[derive(Clone, Debug, Serialize)]
pub struct JavaMethodInfo {
    pub name: String,
    pub descriptor: String,
    pub access_flags: u16,
    pub access: Vec<&'static str>,
}

/// How far one method got. T21-M1 produces listings only.
#[derive(Clone, Debug, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum MethodStatus {
    Complete,
    Partial { reasons: Vec<String> },
    ListingOnly { reason: String },
}

/// One entry of a method's exception table with the catch type resolved.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct JavaException {
    pub start_pc: u16,
    pub end_pc: u16,
    pub handler_pc: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub catch_type: Option<String>,
}

/// A debug variable with its constant-pool name and descriptor resolved.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct JavaLocalVariable {
    pub start_pc: u16,
    pub length: u16,
    pub name: String,
    pub descriptor: String,
    pub slot: u16,
}

/// One method with its bytecode listing and debug tables.
#[derive(Clone, Debug, Serialize)]
pub struct JavaMethod {
    pub class: String,
    pub name: String,
    pub descriptor: String,
    pub access_flags: u16,
    pub access: Vec<&'static str>,
    pub status: MethodStatus,
    pub max_stack: u16,
    pub max_locals: u16,
    pub code_length: usize,
    pub listing: Vec<Instruction>,
    pub line_numbers: Vec<LineEntry>,
    pub locals: Vec<JavaLocalVariable>,
    pub exceptions: Vec<JavaException>,
    pub stack_map_entries: Option<usize>,
    pub diagnostics: Vec<Diagnostic>,
}

/// One external decompiler run. Empty until T21-M7.
#[derive(Clone, Debug, Serialize)]
pub struct ExternalRun {
    pub tool: String,
    pub version: Option<String>,
    pub jar_sha256: Option<String>,
    pub arguments: Vec<String>,
    pub exit_status: Option<i32>,
    pub label: String,
}

pub(super) struct ReportBudget {
    limit: usize,
    remaining: usize,
}

impl ReportBudget {
    pub(super) fn new(limit: usize) -> Self {
        Self {
            limit,
            remaining: limit,
        }
    }

    fn charge(&mut self, bytes: usize) -> Result<(), JvmError> {
        self.remaining = self
            .remaining
            .checked_sub(bytes)
            .ok_or(JvmError::ResourceLimit {
                resource: "JVM report",
                limit: self.limit,
            })?;
        Ok(())
    }

    pub(super) fn records<T>(&mut self, count: usize) -> Result<(), JvmError> {
        self.charge(size_of::<T>().saturating_mul(count))
    }

    pub(super) fn text(&mut self, value: &str) -> Result<(), JvmError> {
        // JSON escapes control bytes, quotes, and backslashes. Charge the
        // escaped text so a report cannot expand many copies of a pool entry.
        let bytes = value
            .bytes()
            .map(|byte| match byte {
                0..=31 => 6,
                b'"' | b'\\' => 2,
                _ => 1,
            })
            .sum();
        self.charge(bytes)
    }

    fn own(&mut self, value: &str) -> Result<String, JvmError> {
        self.text(value)?;
        Ok(value.to_owned())
    }

    fn access(
        &mut self,
        flags: u16,
        context: AccessContext,
    ) -> Result<Vec<&'static str>, JvmError> {
        let access = access_flags(flags, context);
        self.records::<&str>(access.len())?;
        Ok(access)
    }
}

/// Parse `bytes` and build the schema-1 Java report. `artifact_sha256` is the
/// lowercase hex digest the caller computed over the same bytes.
pub fn report(bytes: &[u8], artifact_sha256: String) -> Result<JavaReport, JvmError> {
    let class = class::parse(bytes)?;
    build_report(class, artifact_sha256, MAX_REPORT_BYTES)
}

fn build_report(
    class: ClassFile,
    artifact_sha256: String,
    limit: usize,
) -> Result<JavaReport, JvmError> {
    let mut budget = ReportBudget::new(limit);
    budget.text(&artifact_sha256)?;
    let class_name = class.name()?;
    budget.records::<JavaField>(class.fields.len())?;
    let mut fields = Vec::with_capacity(class.fields.len());
    for member in &class.fields {
        fields.push(JavaField {
            name: budget.own(class.utf8(member.name_index)?)?,
            descriptor: budget.own(class.utf8(member.descriptor_index)?)?,
            access_flags: member.access_flags,
            access: budget.access(member.access_flags, AccessContext::Field)?,
        });
    }

    budget.records::<JavaMethodInfo>(class.methods.len())?;
    budget.records::<JavaMethod>(class.methods.len())?;
    let mut method_infos = Vec::with_capacity(class.methods.len());
    let mut methods = Vec::with_capacity(class.methods.len());
    for member in &class.methods {
        let method_name = class.utf8(member.name_index)?;
        let descriptor = class.utf8(member.descriptor_index)?;
        method_infos.push(JavaMethodInfo {
            name: budget.own(method_name)?,
            descriptor: budget.own(descriptor)?,
            access_flags: member.access_flags,
            access: budget.access(member.access_flags, AccessContext::Method)?,
        });
        let code = member.code();
        let reason = if code.is_some() {
            "bytecode listing only; lowering to JavaFunction lands in T21-M5"
        } else {
            "method has no Code attribute (abstract or native)"
        };
        let mut method = JavaMethod {
            class: budget.own(class_name)?,
            name: budget.own(method_name)?,
            descriptor: budget.own(descriptor)?,
            access_flags: member.access_flags,
            access: budget.access(member.access_flags, AccessContext::Method)?,
            status: MethodStatus::ListingOnly {
                reason: budget.own(reason)?,
            },
            max_stack: 0,
            max_locals: 0,
            code_length: 0,
            listing: Vec::new(),
            line_numbers: Vec::new(),
            locals: Vec::new(),
            exceptions: Vec::new(),
            stack_map_entries: None,
            diagnostics: Vec::new(),
        };
        if let Some(code) = code {
            fill_method_code(&class, code, &mut method, &mut budget)?;
        }
        methods.push(method);
    }

    budget.records::<String>(class.interfaces.len())?;
    let mut interfaces = Vec::with_capacity(class.interfaces.len());
    for &index in &class.interfaces {
        interfaces.push(budget.own(class.class_name(index)?)?);
    }
    let java_class = JavaClass {
        name: budget.own(class_name)?,
        major_version: class.major_version,
        version: class::version_name(class.major_version),
        access_flags: class.access_flags,
        access: budget.access(class.access_flags, AccessContext::Class)?,
        super_name: class
            .super_name()?
            .map(|name| budget.own(name))
            .transpose()?,
        interfaces,
        fields,
        methods: method_infos,
    };
    Ok(JavaReport {
        schema_version: REPORT_SCHEMA_VERSION,
        artifact_sha256,
        kind: JavaKind::Class,
        classes: vec![java_class],
        methods,
        external: Vec::new(),
        android: None,
        diagnostics: class.diagnostics,
    })
}

fn fill_method_code(
    class: &ClassFile,
    code: &Code,
    method: &mut JavaMethod,
    budget: &mut ReportBudget,
) -> Result<(), JvmError> {
    let decoded = disasm::disassemble_bounded(class, &code.code, budget)?;
    method.max_stack = code.max_stack;
    method.max_locals = code.max_locals;
    method.code_length = code.code.len();
    method.listing = decoded.instructions;
    method.diagnostics = decoded.diagnostics;
    budget.records::<LineEntry>(code.line_numbers().len())?;
    method.line_numbers = code.line_numbers().to_vec();

    budget.records::<JavaLocalVariable>(code.local_variables().len())?;
    for local in code.local_variables() {
        method.locals.push(JavaLocalVariable {
            start_pc: local.start_pc,
            length: local.length,
            name: budget.own(class.utf8(local.name_index)?)?,
            descriptor: budget.own(class.utf8(local.descriptor_index)?)?,
            slot: local.slot,
        });
    }

    budget.records::<JavaException>(code.exceptions.len())?;
    for handler in &code.exceptions {
        method.exceptions.push(JavaException {
            start_pc: handler.start_pc,
            end_pc: handler.end_pc,
            handler_pc: handler.handler_pc,
            catch_type: if handler.catch_type == 0 {
                None
            } else {
                Some(budget.own(class.class_name(handler.catch_type)?)?)
            },
        });
    }
    method.stack_map_entries = code.stack_map_entries();
    Ok(())
}

#[derive(Clone, Copy)]
enum AccessContext {
    Class,
    Field,
    Method,
}

fn access_flags(flags: u16, context: AccessContext) -> Vec<&'static str> {
    let mut names = Vec::new();
    let mut push = |mask: u16, name: &'static str| {
        if flags & mask != 0 {
            names.push(name);
        }
    };
    push(0x0001, "ACC_PUBLIC");
    push(0x0002, "ACC_PRIVATE");
    push(0x0004, "ACC_PROTECTED");
    push(0x0008, "ACC_STATIC");
    push(0x0010, "ACC_FINAL");
    match context {
        AccessContext::Class => {
            push(0x0020, "ACC_SUPER");
            push(0x0200, "ACC_INTERFACE");
            push(0x0400, "ACC_ABSTRACT");
            push(0x1000, "ACC_SYNTHETIC");
            push(0x2000, "ACC_ANNOTATION");
            push(0x4000, "ACC_ENUM");
            push(0x8000, "ACC_MODULE");
        }
        AccessContext::Field => {
            push(0x0040, "ACC_VOLATILE");
            push(0x0080, "ACC_TRANSIENT");
            push(0x1000, "ACC_SYNTHETIC");
            push(0x4000, "ACC_ENUM");
        }
        AccessContext::Method => {
            push(0x0020, "ACC_SYNCHRONIZED");
            push(0x0040, "ACC_BRIDGE");
            push(0x0080, "ACC_VARARGS");
            push(0x0100, "ACC_NATIVE");
            push(0x0400, "ACC_ABSTRACT");
            push(0x0800, "ACC_STRICT");
            push(0x1000, "ACC_SYNTHETIC");
        }
    }
    names
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_budget_counts_each_rendered_reference_and_escape() {
        let mut budget = ReportBudget::new(10);
        assert_eq!(budget.own("AB").unwrap(), "AB");
        assert_eq!(budget.own("AB").unwrap(), "AB");
        assert_eq!(budget.own("\0").unwrap(), "\0");
        assert!(matches!(
            budget.own("AB"),
            Err(JvmError::ResourceLimit {
                resource: "JVM report",
                limit: 10
            })
        ));
    }
}
