//! Decode ECMA-335 signature blobs into a bounded arena of types.

mod print;

pub use print::{TokenNamer, print_csharp, print_ilasm};

const MAX_BLOB_BYTES: usize = 64 * 1024;
const MAX_DEPTH: usize = 32;
const MAX_GENERIC_ARITY: u32 = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SigError {
    BlobLimit,
    Truncated { at: usize },
    TrailingBytes { at: usize },
    InvalidHeader { at: usize, value: u8 },
    InvalidElement { at: usize, value: u8 },
    InvalidCompressed { at: usize },
    InvalidToken { at: usize, value: u32 },
    InvalidArray { at: usize },
    InvalidSentinel { at: usize },
    Depth,
    GenericArity,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct TypeId(usize);

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TypeSigArena {
    nodes: Vec<TypeSig>,
}

impl TypeSigArena {
    pub fn get(&self, id: TypeId) -> Option<&TypeSig> {
        self.nodes.get(id.0)
    }

    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    fn push(&mut self, node: TypeSig) -> TypeId {
        let id = TypeId(self.nodes.len());
        self.nodes.push(node);
        id
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Primitive {
    Void,
    Boolean,
    Char,
    I8,
    U8,
    I16,
    U16,
    I32,
    U32,
    I64,
    U64,
    F32,
    F64,
    String,
    NativeInt,
    NativeUInt,
    Object,
    TypedByRef,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NamedType {
    pub token: u32,
    pub value_type: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArrayShape {
    pub rank: u32,
    pub sizes: Vec<u32>,
    pub lower_bounds: Vec<i32>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TypeSig {
    Primitive(Primitive),
    Named(NamedType),
    Var(u32),
    MVar(u32),
    SzArray(TypeId),
    Array {
        element: TypeId,
        shape: ArrayShape,
    },
    Ptr(TypeId),
    ByRef(TypeId),
    GenericInst {
        base: NamedType,
        arguments: Vec<TypeId>,
    },
    FnPtr(MethodSig),
    Modifier {
        required: bool,
        token: u32,
        ty: TypeId,
    },
    Pinned(TypeId),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallingConvention {
    Default,
    Cdecl,
    Stdcall,
    Thiscall,
    Fastcall,
    Vararg,
    Unmanaged,
    NativeVararg,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Sentinel {
    pub before_parameter: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MethodSig {
    pub convention: CallingConvention,
    pub has_this: bool,
    pub explicit_this: bool,
    pub generic_arity: u32,
    pub return_type: TypeId,
    pub parameters: Vec<TypeId>,
    pub sentinel: Option<Sentinel>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PropertySig {
    pub has_this: bool,
    pub property_type: TypeId,
    pub parameters: Vec<TypeId>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Decoded<T> {
    pub arena: TypeSigArena,
    pub signature: T,
}

pub fn decode_method(blob: &[u8]) -> Result<Decoded<MethodSig>, SigError> {
    let mut decoder = Decoder::new(blob)?;
    let mut parts = decoder.method_header()?;
    let return_type = decoder.ty(Context::Return)?;
    while parts.next_parameter(&mut decoder)? {
        parts.parameters.push(decoder.ty(Context::Parameter)?);
    }
    decoder.finish(parts.finish(return_type))
}

pub fn decode_field(blob: &[u8]) -> Result<Decoded<TypeId>, SigError> {
    let mut decoder = Decoder::new(blob)?;
    decoder.header(0x06)?;
    let ty = decoder.ty(Context::Field)?;
    decoder.finish(ty)
}

pub fn decode_property(blob: &[u8]) -> Result<Decoded<PropertySig>, SigError> {
    let mut decoder = Decoder::new(blob)?;
    let flags = decoder.byte()?;
    if flags & !0x20 != 0x08 {
        return Err(SigError::InvalidHeader {
            at: 0,
            value: flags,
        });
    }
    let count = decoder.count()?;
    let property_type = decoder.ty(Context::Parameter)?;
    let parameters = decoder.types(count, Context::Parameter)?;
    decoder.finish(PropertySig {
        has_this: flags & 0x20 != 0,
        property_type,
        parameters,
    })
}

pub fn decode_locals(blob: &[u8]) -> Result<Decoded<Vec<TypeId>>, SigError> {
    let mut decoder = Decoder::new(blob)?;
    decoder.header(0x07)?;
    let count = decoder.count()?;
    let locals = decoder.types(count, Context::Local)?;
    decoder.finish(locals)
}

pub fn decode_type_spec(blob: &[u8]) -> Result<Decoded<TypeId>, SigError> {
    let mut decoder = Decoder::new(blob)?;
    let ty = decoder.ty(Context::Ordinary)?;
    decoder.finish(ty)
}

pub fn decode_method_spec(blob: &[u8]) -> Result<Decoded<Vec<TypeId>>, SigError> {
    let mut decoder = Decoder::new(blob)?;
    decoder.header(0x0a)?;
    let arity = decoder.arity()? as usize;
    let arguments = decoder.types(arity, Context::Ordinary)?;
    decoder.finish(arguments)
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Context {
    Ordinary,
    Field,
    Return,
    Parameter,
    Local,
    UnpinnedLocal,
    Pointer,
}

impl Context {
    fn permits_byref(self) -> bool {
        matches!(
            self,
            Self::Field | Self::Return | Self::Parameter | Self::Local | Self::UnpinnedLocal
        )
    }

    fn permits_typed_reference(self) -> bool {
        self == Self::Pointer || (self != Self::Field && self.permits_byref())
    }
}

enum Wrapper {
    SzArray,
    Ptr,
    ByRef,
    Modifier { required: bool, token: u32 },
    Pinned,
}

impl Wrapper {
    fn apply(self, child: TypeId) -> TypeSig {
        match self {
            Self::SzArray => TypeSig::SzArray(child),
            Self::Ptr => TypeSig::Ptr(child),
            Self::ByRef => TypeSig::ByRef(child),
            Self::Modifier { required, token } => TypeSig::Modifier {
                required,
                token,
                ty: child,
            },
            Self::Pinned => TypeSig::Pinned(child),
        }
    }
}

enum Frame {
    Wrap(Wrapper),
    Array,
    Generic {
        base: NamedType,
        count: usize,
        arguments: Vec<TypeId>,
    },
    FunctionPointer {
        parts: MethodParts,
        return_type: Option<TypeId>,
    },
}

struct MethodParts {
    convention: CallingConvention,
    has_this: bool,
    explicit_this: bool,
    generic_arity: u32,
    count: usize,
    parameters: Vec<TypeId>,
    sentinel: Option<Sentinel>,
}

impl MethodParts {
    fn next_parameter(&mut self, decoder: &mut Decoder<'_>) -> Result<bool, SigError> {
        let more = self.parameters.len() < self.count;
        if more && decoder.peek() == Some(0x41) {
            if !matches!(
                self.convention,
                CallingConvention::Vararg | CallingConvention::NativeVararg
            ) || self.sentinel.is_some()
            {
                return Err(SigError::InvalidSentinel { at: decoder.at });
            }
            self.sentinel = Some(Sentinel {
                before_parameter: self.parameters.len(),
            });
            decoder.byte()?;
        }
        Ok(more)
    }

    fn finish(self, return_type: TypeId) -> MethodSig {
        MethodSig {
            convention: self.convention,
            has_this: self.has_this,
            explicit_this: self.explicit_this,
            generic_arity: self.generic_arity,
            return_type,
            parameters: self.parameters,
            sentinel: self.sentinel,
        }
    }
}

struct Decoder<'a> {
    blob: &'a [u8],
    at: usize,
    arena: TypeSigArena,
}

impl<'a> Decoder<'a> {
    fn new(blob: &'a [u8]) -> Result<Self, SigError> {
        if blob.len() > MAX_BLOB_BYTES {
            return Err(SigError::BlobLimit);
        }
        Ok(Self {
            blob,
            at: 0,
            arena: TypeSigArena::default(),
        })
    }

    fn finish<T>(self, signature: T) -> Result<Decoded<T>, SigError> {
        if self.at != self.blob.len() {
            return Err(SigError::TrailingBytes { at: self.at });
        }
        Ok(Decoded {
            arena: self.arena,
            signature,
        })
    }

    fn peek(&self) -> Option<u8> {
        self.blob.get(self.at).copied()
    }

    fn byte(&mut self) -> Result<u8, SigError> {
        let value = self.peek().ok_or(SigError::Truncated { at: self.at })?;
        self.at += 1;
        Ok(value)
    }

    fn header(&mut self, expected: u8) -> Result<(), SigError> {
        let at = self.at;
        let value = self.byte()?;
        (value == expected)
            .then_some(())
            .ok_or(SigError::InvalidHeader { at, value })
    }

    fn compressed(&mut self) -> Result<(u32, u32), SigError> {
        let at = self.at;
        let first = self.byte()?;
        match first {
            0x00..=0x7f => Ok((u32::from(first), 7)),
            0x80..=0xbf => Ok((
                u32::from(u16::from_be_bytes([first & 0x3f, self.byte()?])),
                14,
            )),
            0xc0..=0xdf => Ok((
                u32::from_be_bytes([first & 0x1f, self.byte()?, self.byte()?, self.byte()?]),
                29,
            )),
            _ => Err(SigError::InvalidCompressed { at }),
        }
    }

    fn unsigned(&mut self) -> Result<u32, SigError> {
        self.compressed().map(|(value, _)| value)
    }

    fn signed(&mut self) -> Result<i32, SigError> {
        let (value, bits) = self.compressed()?;
        let magnitude = (value >> 1) as i32;
        Ok(if value & 1 == 0 {
            magnitude
        } else {
            magnitude - (1 << (bits - 1))
        })
    }

    fn count(&mut self) -> Result<usize, SigError> {
        let count = self.unsigned()? as usize;
        if count > self.blob.len() - self.at {
            return Err(SigError::Truncated {
                at: self.blob.len(),
            });
        }
        Ok(count)
    }

    fn arity(&mut self) -> Result<u32, SigError> {
        let count = self.unsigned()?;
        if !(1..=MAX_GENERIC_ARITY).contains(&count) {
            return Err(SigError::GenericArity);
        }
        Ok(count)
    }

    fn token(&mut self) -> Result<u32, SigError> {
        let at = self.at;
        let value = self.unsigned()?;
        let rid = value >> 2;
        let prefix = match value & 3 {
            0 => 0x0200_0000,
            1 => 0x0100_0000,
            2 => 0x1b00_0000,
            _ => return Err(SigError::InvalidToken { at, value }),
        };
        if !(1..=0x00ff_ffff).contains(&rid) {
            return Err(SigError::InvalidToken { at, value });
        }
        Ok(prefix | rid)
    }

    fn method_header(&mut self) -> Result<MethodParts, SigError> {
        let at = self.at;
        let flags = self.byte()?;
        let invalid = SigError::InvalidHeader { at, value: flags };
        let has_this = flags & 0x20 != 0;
        let explicit_this = flags & 0x40 != 0;
        if flags & 0x80 != 0 || (explicit_this && !has_this) {
            return Err(invalid);
        }
        let convention = match flags & 0x0f {
            0 => CallingConvention::Default,
            1 => CallingConvention::Cdecl,
            2 => CallingConvention::Stdcall,
            3 => CallingConvention::Thiscall,
            4 => CallingConvention::Fastcall,
            5 => CallingConvention::Vararg,
            9 => CallingConvention::Unmanaged,
            11 => CallingConvention::NativeVararg,
            _ => return Err(invalid),
        };
        let generic_arity = if flags & 0x10 != 0 { self.arity()? } else { 0 };
        let count = self.count()?;
        Ok(MethodParts {
            convention,
            has_this,
            explicit_this,
            generic_arity,
            count,
            parameters: Vec::new(),
            sentinel: None,
        })
    }

    fn array(&mut self, element: TypeId) -> Result<TypeSig, SigError> {
        let at = self.at;
        let rank = self.unsigned()?;
        if rank == 0 {
            return Err(SigError::InvalidArray { at });
        }
        let size_count = self.count()?;
        if size_count > rank as usize {
            return Err(SigError::InvalidArray { at });
        }
        let sizes = (0..size_count)
            .map(|_| self.unsigned())
            .collect::<Result<_, _>>()?;
        let bound_count = self.count()?;
        if bound_count > rank as usize {
            return Err(SigError::InvalidArray { at });
        }
        let lower_bounds = (0..bound_count)
            .map(|_| self.signed())
            .collect::<Result<_, _>>()?;
        Ok(TypeSig::Array {
            element,
            shape: ArrayShape {
                rank,
                sizes,
                lower_bounds,
            },
        })
    }

    fn types(&mut self, count: usize, context: Context) -> Result<Vec<TypeId>, SigError> {
        (0..count).map(|_| self.ty(context)).collect()
    }

    fn ty(&mut self, mut context: Context) -> Result<TypeId, SigError> {
        let mut parents = Vec::new();
        'read: loop {
            if parents.len() >= MAX_DEPTH {
                return Err(SigError::Depth);
            }
            let at = self.at;
            let value = self.byte()?;
            let (frame, child_context) = match value {
                0x0f => (Frame::Wrap(Wrapper::Ptr), Context::Pointer),
                0x10 if context.permits_byref() => (Frame::Wrap(Wrapper::ByRef), Context::Ordinary),
                0x14 => (Frame::Array, Context::Ordinary),
                0x15 => {
                    let at = self.at;
                    let kind = self.byte()?;
                    if !matches!(kind, 0x11 | 0x12) {
                        return Err(SigError::InvalidElement { at, value: kind });
                    }
                    let base = NamedType {
                        value_type: kind == 0x11,
                        token: self.token()?,
                    };
                    let count = self.arity()? as usize;
                    (
                        Frame::Generic {
                            base,
                            count,
                            arguments: Vec::new(),
                        },
                        Context::Ordinary,
                    )
                }
                0x1b => (
                    Frame::FunctionPointer {
                        parts: self.method_header()?,
                        return_type: None,
                    },
                    Context::Return,
                ),
                0x1d => (Frame::Wrap(Wrapper::SzArray), Context::Ordinary),
                0x1f | 0x20 => (
                    Frame::Wrap(Wrapper::Modifier {
                        required: value == 0x1f,
                        token: self.token()?,
                    }),
                    context,
                ),
                0x45 if context == Context::Local => {
                    (Frame::Wrap(Wrapper::Pinned), Context::UnpinnedLocal)
                }
                _ => {
                    let leaf = self.leaf(context, at, value)?;
                    let mut child = self.arena.push(leaf);
                    while let Some(parent) = parents.pop() {
                        let node = match parent {
                            Frame::Wrap(wrapper) => wrapper.apply(child),
                            Frame::Array => self.array(child)?,
                            Frame::Generic {
                                base,
                                count,
                                mut arguments,
                            } => {
                                arguments.push(child);
                                if arguments.len() < count {
                                    parents.push(Frame::Generic {
                                        base,
                                        count,
                                        arguments,
                                    });
                                    context = Context::Ordinary;
                                    continue 'read;
                                }
                                TypeSig::GenericInst { base, arguments }
                            }
                            Frame::FunctionPointer {
                                mut parts,
                                return_type,
                            } => {
                                let return_type = match return_type {
                                    Some(ty) => {
                                        parts.parameters.push(child);
                                        ty
                                    }
                                    None => child,
                                };
                                if parts.next_parameter(self)? {
                                    parents.push(Frame::FunctionPointer {
                                        parts,
                                        return_type: Some(return_type),
                                    });
                                    context = Context::Parameter;
                                    continue 'read;
                                }
                                TypeSig::FnPtr(parts.finish(return_type))
                            }
                        };
                        child = self.arena.push(node);
                    }
                    return Ok(child);
                }
            };
            parents.push(frame);
            context = child_context;
        }
    }

    fn leaf(&mut self, context: Context, at: usize, value: u8) -> Result<TypeSig, SigError> {
        let primitive = match value {
            0x01 if matches!(context, Context::Return | Context::Pointer) => Primitive::Void,
            0x02 => Primitive::Boolean,
            0x03 => Primitive::Char,
            0x04 => Primitive::I8,
            0x05 => Primitive::U8,
            0x06 => Primitive::I16,
            0x07 => Primitive::U16,
            0x08 => Primitive::I32,
            0x09 => Primitive::U32,
            0x0a => Primitive::I64,
            0x0b => Primitive::U64,
            0x0c => Primitive::F32,
            0x0d => Primitive::F64,
            0x0e => Primitive::String,
            0x11 | 0x12 => {
                return Ok(TypeSig::Named(NamedType {
                    value_type: value == 0x11,
                    token: self.token()?,
                }));
            }
            0x13 => return self.unsigned().map(TypeSig::Var),
            0x16 if context.permits_typed_reference() => Primitive::TypedByRef,
            0x18 => Primitive::NativeInt,
            0x19 => Primitive::NativeUInt,
            0x1c => Primitive::Object,
            0x1e => return self.unsigned().map(TypeSig::MVar),
            0x41 => return Err(SigError::InvalidSentinel { at }),
            _ => return Err(SigError::InvalidElement { at, value }),
        };
        Ok(TypeSig::Primitive(primitive))
    }
}

#[cfg(test)]
mod tests;
