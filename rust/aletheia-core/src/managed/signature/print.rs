use super::{
    ArrayShape, CallingConvention, MethodSig, NamedType, Primitive, TypeId, TypeSig, TypeSigArena,
};
use std::borrow::Cow;
use std::fmt::Write;

const MAX_CLR_ARRAY_RANK: usize = 32;

pub trait TokenNamer {
    /// Return the qualified metadata name for a full token. Separate nested types with `+`.
    fn type_name(&self, token: u32) -> Option<Cow<'_, str>>;
}

pub fn print_csharp(arena: &TypeSigArena, ty: TypeId, names: &impl TokenNamer) -> String {
    Printer::new(arena, names, Syntax::CSharp).render(ty)
}

pub fn print_ilasm(arena: &TypeSigArena, ty: TypeId, names: &impl TokenNamer) -> String {
    Printer::new(arena, names, Syntax::Ilasm).render(ty)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Syntax {
    CSharp,
    Ilasm,
}

struct Printer<'a, N> {
    arena: &'a TypeSigArena,
    names: &'a N,
    syntax: Syntax,
    out: String,
}

impl<'a, N: TokenNamer> Printer<'a, N> {
    fn new(arena: &'a TypeSigArena, names: &'a N, syntax: Syntax) -> Self {
        Self {
            arena,
            names,
            syntax,
            out: String::new(),
        }
    }

    fn render(mut self, ty: TypeId) -> String {
        self.ty(ty);
        self.out
    }

    fn ty(&mut self, id: TypeId) {
        let Some(ty) = self.arena.get(id) else {
            self.out.push_str("<invalid type>");
            return;
        };
        match ty {
            TypeSig::Primitive(primitive) => {
                self.out.push_str(primitive_name(*primitive, self.syntax))
            }
            TypeSig::Named(ty) => self.named(*ty),
            TypeSig::Var(index) => self.variable(*index, false),
            TypeSig::MVar(index) => self.variable(*index, true),
            TypeSig::SzArray(element) => {
                self.ty(*element);
                self.out.push_str("[]");
            }
            TypeSig::Array { element, shape } => {
                self.ty(*element);
                self.array_shape(shape);
            }
            TypeSig::Ptr(element) => {
                self.ty(*element);
                self.out.push('*');
            }
            TypeSig::ByRef(element) => {
                if self.syntax == Syntax::CSharp {
                    self.out.push_str("ref ");
                    self.ty(*element);
                } else {
                    self.ty(*element);
                    self.out.push('&');
                }
            }
            TypeSig::GenericInst { base, arguments } => {
                self.generic(*base, arguments);
            }
            TypeSig::FnPtr(method) => self.function_pointer(method),
            TypeSig::Modifier {
                required,
                token,
                ty,
            } => {
                self.ty(*ty);
                self.out
                    .push_str(if *required { " modreq(" } else { " modopt(" });
                self.token(*token);
                self.out.push(')');
            }
            TypeSig::Pinned(element) => {
                self.ty(*element);
                self.out.push_str(" pinned");
            }
        }
    }

    fn named(&mut self, ty: NamedType) {
        if self.syntax == Syntax::Ilasm {
            self.out.push_str(if ty.value_type {
                "valuetype "
            } else {
                "class "
            });
        }
        self.token(ty.token);
    }

    fn token(&mut self, token: u32) {
        if let Some(name) = self.names.type_name(token) {
            let separator = if self.syntax == Syntax::CSharp {
                '.'
            } else {
                '/'
            };
            for (index, component) in name.split('+').enumerate() {
                if index != 0 {
                    self.out.push(separator);
                }
                self.out.push_str(component);
            }
        } else {
            write!(self.out, "type_{token:08x}").expect("String writes cannot fail");
        }
    }

    fn generic(&mut self, base: NamedType, arguments: &[TypeId]) {
        if self.syntax == Syntax::CSharp
            && let Some(name) = self.names.type_name(base.token)
        {
            let components = name.split('+');
            if components
                .clone()
                .map(|piece| arity(piece).1)
                .sum::<usize>()
                == arguments.len()
            {
                let mut remaining = arguments;
                for (index, piece) in components.enumerate() {
                    if index != 0 {
                        self.out.push('.');
                    }
                    let (name, count) = arity(piece);
                    self.out.push_str(name);
                    if count != 0 {
                        let (selected, next) = remaining.split_at(count);
                        self.generic_arguments(selected);
                        remaining = next;
                    }
                }
                return;
            }
        }
        self.named(base);
        self.generic_arguments(arguments);
    }

    fn generic_arguments(&mut self, arguments: &[TypeId]) {
        self.out.push('<');
        for (index, argument) in arguments.iter().enumerate() {
            if index != 0 {
                self.out.push_str(", ");
            }
            self.ty(*argument);
        }
        self.out.push('>');
    }

    fn variable(&mut self, index: u32, method: bool) {
        let prefix = match (self.syntax, method) {
            (Syntax::CSharp, false) => "T",
            (Syntax::CSharp, true) => "M",
            (Syntax::Ilasm, false) => "!",
            (Syntax::Ilasm, true) => "!!",
        };
        write!(self.out, "{prefix}{index}").expect("String writes cannot fail");
    }

    fn array_shape(&mut self, shape: &ArrayShape) {
        self.out.push('[');
        let rank = shape.rank as usize;
        let displayed = if rank > MAX_CLR_ARRAY_RANK {
            // Keep large declared ranks visible without padding them with commas.
            write!(self.out, "rank={rank}").expect("String writes cannot fail");
            let specified = shape.sizes.len().max(shape.lower_bounds.len());
            if specified != 0 {
                self.out.push_str(", ");
            }
            specified
        } else {
            rank
        };
        for dimension in 0..displayed {
            if dimension != 0 {
                self.out.push(',');
            }
            let lower = shape.lower_bounds.get(dimension).copied();
            if let Some(&size) = shape.sizes.get(dimension) {
                let lower = i64::from(lower.unwrap_or_default());
                let upper = lower + i64::from(size) - 1;
                write!(self.out, "{lower}...{upper}").expect("String writes cannot fail");
            } else if let Some(lower) = lower {
                write!(self.out, "{lower}...").expect("String writes cannot fail");
            } else if shape.rank == 1 {
                self.out.push_str(if self.syntax == Syntax::Ilasm {
                    "..."
                } else {
                    "*"
                });
            }
        }
        self.out.push(']');
    }

    fn parameters(&mut self, method: &MethodSig) {
        for (index, parameter) in method.parameters.iter().enumerate() {
            if index != 0 {
                self.out.push_str(", ");
            }
            if method
                .sentinel
                .is_some_and(|marker| marker.before_parameter == index)
            {
                self.out.push_str("..., ");
            }
            self.ty(*parameter);
        }
    }

    fn function_pointer(&mut self, method: &MethodSig) {
        if self.syntax == Syntax::CSharp {
            let convention = match method.convention {
                CallingConvention::Default | CallingConvention::Vararg => "",
                CallingConvention::Cdecl => " unmanaged[Cdecl]",
                CallingConvention::Stdcall => " unmanaged[Stdcall]",
                CallingConvention::Thiscall => " unmanaged[Thiscall]",
                CallingConvention::Fastcall => " unmanaged[Fastcall]",
                CallingConvention::Unmanaged | CallingConvention::NativeVararg => " unmanaged",
            };
            self.out.push_str("delegate*");
            self.out.push_str(convention);
            self.out.push('<');
            self.parameters(method);
            if !method.parameters.is_empty() {
                self.out.push_str(", ");
            }
            self.ty(method.return_type);
            self.out.push('>');
        } else {
            self.out.push_str("method ");
            if method.has_this {
                self.out.push_str("instance ");
            }
            if method.explicit_this {
                self.out.push_str("explicit ");
            }
            self.out.push_str(match method.convention {
                CallingConvention::Default => "",
                CallingConvention::Cdecl => "unmanaged cdecl ",
                CallingConvention::Stdcall => "unmanaged stdcall ",
                CallingConvention::Thiscall => "unmanaged thiscall ",
                CallingConvention::Fastcall => "unmanaged fastcall ",
                CallingConvention::Vararg => "vararg ",
                CallingConvention::Unmanaged => "unmanaged ",
                CallingConvention::NativeVararg => "unmanaged vararg ",
            });
            self.ty(method.return_type);
            self.out.push_str(" *(");
            self.parameters(method);
            self.out.push(')');
        }
    }
}

fn arity(name: &str) -> (&str, usize) {
    name.rsplit_once('`')
        .and_then(|(name, digits)| {
            let count = digits.parse::<usize>().ok()?;
            (1..=super::MAX_GENERIC_ARITY as usize)
                .contains(&count)
                .then_some((name, count))
        })
        .unwrap_or((name, 0))
}

fn primitive_name(primitive: Primitive, syntax: Syntax) -> &'static str {
    let (csharp, ilasm) = match primitive {
        Primitive::Void => ("void", "void"),
        Primitive::Boolean => ("bool", "bool"),
        Primitive::Char => ("char", "char"),
        Primitive::I8 => ("sbyte", "int8"),
        Primitive::U8 => ("byte", "unsigned int8"),
        Primitive::I16 => ("short", "int16"),
        Primitive::U16 => ("ushort", "unsigned int16"),
        Primitive::I32 => ("int", "int32"),
        Primitive::U32 => ("uint", "unsigned int32"),
        Primitive::I64 => ("long", "int64"),
        Primitive::U64 => ("ulong", "unsigned int64"),
        Primitive::F32 => ("float", "float32"),
        Primitive::F64 => ("double", "float64"),
        Primitive::String => ("string", "string"),
        Primitive::NativeInt => ("nint", "native int"),
        Primitive::NativeUInt => ("nuint", "native unsigned int"),
        Primitive::Object => ("object", "object"),
        Primitive::TypedByRef => ("TypedReference", "typedref"),
    };
    if syntax == Syntax::CSharp {
        csharp
    } else {
        ilasm
    }
}
