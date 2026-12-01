use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct LibraryId(pub u16);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TypeId(pub u32);

/// An arena index. Use a library's canonical identity when persisting an application.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeRef {
    pub library: LibraryId,
    pub id: TypeId,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamedType {
    pub name: Option<String>,
    pub kind: TypeKind,
    pub origin: Origin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Sign {
    Unknown,
    Signed,
    Unsigned,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CharUnit {
    Ansi,
    Utf16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TypeKind {
    // An empty struct variant rejects stray fields in internally tagged JSON.
    Void {},
    Bool {
        bytes: u8,
    },
    Int {
        bytes: u8,
        sign: Sign,
    },
    Char {
        unit: CharUnit,
    },
    Float {
        bytes: u8,
    },
    Pointer {
        target: TypeRef,
        bytes: u8,
    },
    Array {
        element: TypeRef,
        count: Option<u64>,
    },
    Record(Record),
    Enum {
        underlying: TypeRef,
        values: Vec<EnumValue>,
    },
    Function(FunctionType),
    Typedef {
        target: TypeRef,
    },
    Opaque {
        bytes: Option<u64>,
    },
    Unknown {
        bytes: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordKind {
    Struct,
    Class,
    Union,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub record_kind: RecordKind,
    pub byte_size: Option<u64>,
    pub packing: Option<u8>,
    pub members: Vec<Member>,
    pub bases: Vec<Base>,
    pub vtable: Option<VtableShape>,
    pub complete: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Member {
    pub name: Option<String>,
    pub offset: Option<u64>,
    pub ty: TypeRef,
    pub bitfield: Option<Bitfield>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bitfield {
    pub width: u16,
    pub lsb: Option<u16>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Base {
    pub ty: TypeRef,
    pub offset: Option<u64>,
    pub r#virtual: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VtableShape {
    pub offset: u64,
    pub slots: Vec<Option<TypeRef>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnumValue {
    pub name: String,
    /// Raw bits in the representation of the underlying integer type.
    pub bits: u64,
}

/// Serialized convention names shared with the later ABI classifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Convention {
    Unknown,
    Win64,
    X64Vectorcall,
    X86Cdecl,
    X86Stdcall,
    X86Fastcall,
    X86Thiscall,
    X86Vectorcall,
    DelphiRegister,
    GccRegparm,
    SysvAmd64,
    Aapcs64,
    WindowsArm64,
    AppleArm64,
    GoAbiInternalAmd64,
    GoAbiInternalArm64,
    GoAbi0,
    Custom,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Parameter {
    pub name: Option<String>,
    pub ty: TypeRef,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FunctionType {
    pub ret: TypeRef,
    pub params: Vec<Parameter>,
    pub convention: Convention,
    pub variadic: bool,
    pub noreturn: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeScheme {
    Go,
    Rust,
    Delphi,
    Objc,
    Swift,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Origin {
    // An empty struct variant rejects stray fields in internally tagged JSON.
    Builtin {},
    Win32 {
        qualified_name: String,
        token: u32,
    },
    Pdb {
        guid: [u8; 16],
        age: u32,
        type_index: u32,
    },
    Dwarf {
        die: u64,
    },
    Header {
        sha256: String,
        line: u32,
    },
    Analyst {
        op_id: String,
    },
    Rtti {
        locator_rva: u32,
    },
    Runtime {
        scheme: RuntimeScheme,
        rva: u32,
    },
    Library {
        name: String,
        version: String,
        digest: String,
    },
    Inferred {
        function_rva: u32,
        first_va: u64,
    },
}
