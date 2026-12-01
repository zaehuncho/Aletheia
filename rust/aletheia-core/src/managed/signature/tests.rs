use super::*;
use std::borrow::Cow;

#[derive(Clone, Copy, Debug)]
enum Root {
    Method,
    Field,
    Property,
    Locals,
    Type,
    MethodSpec,
}

#[derive(Debug, Eq, PartialEq)]
enum Signature {
    Method(MethodSig),
    Field(TypeId),
    Property(PropertySig),
    Locals(Vec<TypeId>),
    Type(TypeId),
    MethodSpec(Vec<TypeId>),
}

fn decode(root: Root, bytes: &[u8]) -> Result<Decoded<Signature>, SigError> {
    fn into_case<T>(value: Decoded<T>, wrap: impl FnOnce(T) -> Signature) -> Decoded<Signature> {
        Decoded {
            arena: value.arena,
            signature: wrap(value.signature),
        }
    }
    Ok(match root {
        Root::Method => into_case(decode_method(bytes)?, Signature::Method),
        Root::Field => into_case(decode_field(bytes)?, Signature::Field),
        Root::Property => into_case(decode_property(bytes)?, Signature::Property),
        Root::Locals => into_case(decode_locals(bytes)?, Signature::Locals),
        Root::Type => into_case(decode_type_spec(bytes)?, Signature::Type),
        Root::MethodSpec => into_case(decode_method_spec(bytes)?, Signature::MethodSpec),
    })
}

const PRIMITIVES: &[(u8, Primitive)] = &[
    (0x02, Primitive::Boolean),
    (0x03, Primitive::Char),
    (0x04, Primitive::I8),
    (0x05, Primitive::U8),
    (0x06, Primitive::I16),
    (0x07, Primitive::U16),
    (0x08, Primitive::I32),
    (0x09, Primitive::U32),
    (0x0a, Primitive::I64),
    (0x0b, Primitive::U64),
    (0x0c, Primitive::F32),
    (0x0d, Primitive::F64),
    (0x0e, Primitive::String),
    (0x18, Primitive::NativeInt),
    (0x19, Primitive::NativeUInt),
    (0x1c, Primitive::Object),
];

#[test]
fn primitive_and_named_tokens_use_ecma_element_codes() {
    for &(code, primitive) in PRIMITIVES {
        let result = decode_type_spec(&[code]).unwrap();
        assert_eq!(
            result.arena.get(result.signature),
            Some(&TypeSig::Primitive(primitive))
        );
    }
    let bytes = [0, 1, 0x01, 0x16];
    let result = decode_method(&bytes).unwrap();
    assert_eq!(
        result.arena.get(result.signature.return_type),
        Some(&TypeSig::Primitive(Primitive::Void))
    );
    assert_eq!(
        result.arena.get(result.signature.parameters[0]),
        Some(&TypeSig::Primitive(Primitive::TypedByRef))
    );
    for (encoded, decoded, value_type) in [
        (&[0x12, 0x04][..], 0x0200_0001, false),
        (&[0x11, 0x80, 0x81][..], 0x0100_0020, true),
        (&[0x12, 0xc0, 0x00, 0x40, 0x02][..], 0x1b00_1000, false),
    ] {
        let result = decode_type_spec(encoded).unwrap();
        assert_eq!(
            result.arena.get(result.signature),
            Some(&TypeSig::Named(NamedType {
                token: decoded,
                value_type
            }))
        );
    }
}

#[test]
fn root_forms_and_nested_function_pointer_preserve_flags_and_sentinel() {
    let blob = [
        0x35, 2, 2, 0x1b, 0x02, 1, 0x01, 0x08, 0x13, 3, 0x41, 0x1e, 4,
    ];
    let decoded = decode_method(&blob).unwrap();
    let method = &decoded.signature;
    assert_eq!(method.convention, CallingConvention::Vararg);
    assert!(method.has_this);
    assert!(!method.explicit_this);
    assert_eq!(method.generic_arity, 2);
    assert_eq!(
        method.sentinel,
        Some(Sentinel {
            before_parameter: 1
        })
    );
    assert_eq!(
        decoded.arena.get(method.parameters[0]),
        Some(&TypeSig::Var(3))
    );
    assert_eq!(
        decoded.arena.get(method.parameters[1]),
        Some(&TypeSig::MVar(4))
    );
    let Some(TypeSig::FnPtr(pointer)) = decoded.arena.get(method.return_type) else {
        panic!("function pointer")
    };
    assert_eq!(pointer.convention, CallingConvention::Stdcall);
    assert_eq!(
        decoded.arena.get(pointer.return_type),
        Some(&TypeSig::Primitive(Primitive::Void))
    );
    assert_eq!(
        decoded.arena.get(pointer.parameters[0]),
        Some(&TypeSig::Primitive(Primitive::I32))
    );

    let property = decode_property(&[0x28, 1, 0x08, 0x0e]).unwrap();
    assert!(property.signature.has_this);
    assert_eq!(
        property.arena.get(property.signature.property_type),
        Some(&TypeSig::Primitive(Primitive::I32))
    );
    assert_eq!(
        property.arena.get(property.signature.parameters[0]),
        Some(&TypeSig::Primitive(Primitive::String))
    );

    let local = decode_locals(&[0x07, 1, 0x45, 0x10, 0x08]).unwrap();
    let Some(TypeSig::Pinned(child)) = local.arena.get(local.signature[0]) else {
        panic!("pinned")
    };
    let Some(TypeSig::ByRef(child)) = local.arena.get(*child) else {
        panic!("byref")
    };
    assert_eq!(
        local.arena.get(*child),
        Some(&TypeSig::Primitive(Primitive::I32))
    );

    let instantiation = decode_method_spec(&[0x0a, 2, 0x09, 0x15, 0x11, 0x05, 1, 0x08]).unwrap();
    let Some(TypeSig::GenericInst { base, arguments }) =
        instantiation.arena.get(instantiation.signature[1])
    else {
        panic!("generic instance")
    };
    assert_eq!(
        *base,
        NamedType {
            token: 0x0100_0001,
            value_type: true
        }
    );
    assert_eq!(
        instantiation.arena.get(arguments[0]),
        Some(&TypeSig::Primitive(Primitive::I32))
    );
}

struct Names;

impl TokenNamer for Names {
    fn type_name(&self, token: u32) -> Option<Cow<'_, str>> {
        match token {
            0x0100_0001 => Some(Cow::Borrowed("List`1")),
            0x0100_0002 => Some(Cow::Borrowed("IsVolatile")),
            _ => None,
        }
    }
}

#[test]
fn prints_csharp_and_ilasm_type_goldens() {
    for (bytes, csharp, ilasm) in [
        (
            &[0x06, 0x1d, 0x15, 0x12, 0x05, 1, 0x08][..],
            "List<int>[]",
            "class List`1<int32>[]",
        ),
        (&[0x06, 0x0f, 0x08][..], "int*", "int32*"),
        (&[0x06, 0x0f, 0x01][..], "void*", "void*"),
        (&[0x06, 0x1e, 0][..], "M0", "!!0"),
        (
            &[0x06, 0x14, 0x08, 2, 0, 2, 0, 0][..],
            "int[0...,0...]",
            "int32[0...,0...]",
        ),
        (
            &[0x06, 0x14, 0x08, 2, 2, 5, 2, 2, 0x7b, 0x80, 0x80][..],
            "int[-3...1,64...65]",
            "int32[-3...1,64...65]",
        ),
        (
            &[0x06, 0x1f, 0x09, 0x20, 0x0d, 0x08][..],
            "int modopt(type_01000003) modreq(IsVolatile)",
            "int32 modopt(type_01000003) modreq(IsVolatile)",
        ),
        (
            &[0x06, 0x1b, 1, 1, 0x01, 0x08][..],
            "delegate* unmanaged[Cdecl]<int, void>",
            "method unmanaged cdecl void *(int32)",
        ),
        (
            &[0x06, 0x1b, 5, 2, 0x08, 0x08, 0x41, 0x0e][..],
            "delegate*<int, ..., string, int>",
            "method vararg int32 *(int32, ..., string)",
        ),
    ] {
        let decoded = decode_field(bytes).unwrap();
        assert_eq!(
            print_csharp(&decoded.arena, decoded.signature, &Names),
            csharp
        );
        assert_eq!(
            print_ilasm(&decoded.arena, decoded.signature, &Names),
            ilasm
        );
    }
    let decoded = decode_method(&[0, 0, 0x10, 0x08]).unwrap();
    assert_eq!(
        print_csharp(&decoded.arena, decoded.signature.return_type, &Names),
        "ref int"
    );
    assert_eq!(
        print_ilasm(&decoded.arena, decoded.signature.return_type, &Names),
        "int32&"
    );
}

#[test]
fn supports_a_managed_byref_field_as_emitted_for_dotnet_span() {
    let decoded = decode_field(&[0x06, 0x10, 0x13, 0]).unwrap();
    assert_eq!(
        print_csharp(&decoded.arena, decoded.signature, &Names),
        "ref T0"
    );
    assert_eq!(
        print_ilasm(&decoded.arena, decoded.signature, &Names),
        "!0&"
    );
}

#[test]
fn supports_a_pointer_to_typed_reference_as_emitted_in_dotnet_corelib() {
    let decoded = decode_method(&[0, 1, 1, 0x0f, 0x16]).unwrap();
    let parameter = decoded.signature.parameters[0];
    assert_eq!(
        print_csharp(&decoded.arena, parameter, &Names),
        "TypedReference*"
    );
    assert_eq!(print_ilasm(&decoded.arena, parameter, &Names), "typedref*");
}

#[test]
fn type_depth_generic_arity_and_input_budgets_are_enforced() {
    let mut nested = vec![0x1d; 31];
    nested.push(0x08);
    assert_eq!(decode_type_spec(&nested).unwrap().arena.len(), 32);
    nested.insert(0, 0x0f);
    assert_eq!(decode_type_spec(&nested), Err(SigError::Depth));

    let mut pointer_chain = [0x1b, 0, 0].repeat(32);
    pointer_chain.push(0x08);
    assert_eq!(decode_type_spec(&pointer_chain), Err(SigError::Depth));

    let mut generic = vec![0x0a, 64];
    generic.extend([0x08; 64]);
    assert_eq!(decode_method_spec(&generic).unwrap().signature.len(), 64);
    for arity in [0, 65] {
        assert_eq!(
            decode_method_spec(&[0x0a, arity]),
            Err(SigError::GenericArity)
        );
        assert_eq!(decode_method(&[0x10, arity]), Err(SigError::GenericArity));
        assert_eq!(
            decode_type_spec(&[0x15, 0x12, 4, arity]),
            Err(SigError::GenericArity)
        );
    }
    assert_eq!(
        decode_type_spec(&vec![0x08; MAX_BLOB_BYTES + 1]),
        Err(SigError::BlobLimit)
    );
}

#[test]
fn malformed_headers_indexes_types_and_shapes_have_typed_errors() {
    for (root, bytes, expected) in [
        (
            Root::Method,
            &[0x40, 0, 1][..],
            SigError::InvalidHeader { at: 0, value: 0x40 },
        ),
        (
            Root::Field,
            &[0x07, 0][..],
            SigError::InvalidHeader { at: 0, value: 0x07 },
        ),
        (
            Root::Type,
            &[0x08, 0x08][..],
            SigError::TrailingBytes { at: 1 },
        ),
        (
            Root::Type,
            &[0x13, 0xe0][..],
            SigError::InvalidCompressed { at: 1 },
        ),
        (
            Root::Type,
            &[0x12, 0][..],
            SigError::InvalidToken { at: 1, value: 0 },
        ),
        (
            Root::Type,
            &[0x12, 7][..],
            SigError::InvalidToken { at: 1, value: 7 },
        ),
        (
            Root::Type,
            &[0x12, 0xc4, 0, 0, 0][..],
            SigError::InvalidToken {
                at: 1,
                value: 0x0400_0000,
            },
        ),
        (
            Root::Type,
            &[0x14, 0x08, 0][..],
            SigError::InvalidArray { at: 2 },
        ),
        (
            Root::Type,
            &[0x14, 0x08, 1, 2, 0, 0][..],
            SigError::InvalidArray { at: 2 },
        ),
        (
            Root::Type,
            &[0x14, 0x08, 1, 0, 2, 0, 0][..],
            SigError::InvalidArray { at: 2 },
        ),
        (
            Root::Type,
            &[0x17][..],
            SigError::InvalidElement { at: 0, value: 0x17 },
        ),
        (
            Root::Field,
            &[0x06, 0x01][..],
            SigError::InvalidElement { at: 1, value: 0x01 },
        ),
        (
            Root::Field,
            &[0x06, 0x45, 8][..],
            SigError::InvalidElement { at: 1, value: 0x45 },
        ),
        (
            Root::Type,
            &[0x15, 0x08][..],
            SigError::InvalidElement { at: 1, value: 0x08 },
        ),
        (
            Root::Method,
            &[0, 1, 1, 0x41, 8][..],
            SigError::InvalidSentinel { at: 3 },
        ),
        (
            Root::Method,
            &[5, 2, 1, 0x41, 8, 0x41, 8][..],
            SigError::InvalidSentinel { at: 5 },
        ),
    ] {
        assert_eq!(decode(root, bytes), Err(expected), "{root:?} {bytes:02x?}");
    }
}

#[test]
fn every_prefix_of_each_signature_form_is_rejected_as_truncated() {
    for (root, bytes) in [
        (
            Root::Method,
            &[0x35, 2, 2, 0x1b, 2, 1, 1, 8, 0x13, 3, 0x41, 0x1e, 4][..],
        ),
        (Root::Field, &[6, 0x1d, 0x15, 0x12, 5, 1, 8][..]),
        (Root::Property, &[0x28, 1, 8, 0x0e][..]),
        (Root::Locals, &[7, 2, 0x45, 0x10, 8, 0x16][..]),
        (
            Root::Type,
            &[0x14, 8, 2, 1, 0xc0, 0, 0x40, 0, 1, 0x80, 0x80][..],
        ),
        (Root::MethodSpec, &[0x0a, 2, 0x09, 0x15, 0x11, 5, 1, 8][..]),
    ] {
        assert!(decode(root, bytes).is_ok());
        for end in 0..bytes.len() {
            assert!(
                matches!(decode(root, &bytes[..end]), Err(SigError::Truncated { .. })),
                "{root:?} prefix {end}"
            );
        }
    }
}

#[test]
fn large_encoded_array_ranks_are_retained_and_rendered_compactly() {
    let decoded = decode_type_spec(&[0x14, 0x08, 0xdf, 0xff, 0xff, 0xff, 0, 1, 0]).unwrap();
    let Some(TypeSig::Array { shape, .. }) = decoded.arena.get(decoded.signature) else {
        panic!("array type");
    };
    assert_eq!(shape.rank, 0x1fff_ffff);
    assert_eq!(shape.lower_bounds, [0]);
    assert_eq!(
        print_csharp(&decoded.arena, decoded.signature, &Names),
        "int[rank=536870911, 0...]"
    );
    assert_eq!(
        print_ilasm(&decoded.arena, decoded.signature, &Names),
        "int32[rank=536870911, 0...]"
    );
}

#[test]
fn malformed_signature_mutations_cannot_expand_the_arena_past_the_blob() {
    for (root, seed) in [
        (
            Root::Method,
            &[0x35, 2, 2, 0x1b, 2, 1, 1, 8, 0x13, 3, 0x41, 0x1e, 4][..],
        ),
        (Root::Field, &[6, 0x1d, 0x15, 0x12, 5, 1, 8][..]),
        (Root::Property, &[0x28, 1, 8, 0x0e][..]),
        (Root::Locals, &[7, 2, 0x45, 0x10, 8, 0x16][..]),
        (Root::Type, &[0x14, 8, 2, 0, 2, 0, 0][..]),
        (Root::MethodSpec, &[0x0a, 2, 0x09, 0x15, 0x11, 5, 1, 8][..]),
    ] {
        let edits = crate::test_mutations::byte_mutations(seed, 2048, 0x425a_7bbb_9173_1457);
        for bytes in edits {
            if let Ok(decoded) = decode(root, &bytes) {
                assert!(decoded.arena.len() <= bytes.len());
            }
        }
    }
}

fn emit_number(out: &mut Vec<u8>, value: u32, width: usize) {
    let mut bytes = value.to_be_bytes();
    let start = 4 - width;
    bytes[start] |= match width {
        1 => 0,
        2 => 0x80,
        4 => 0xc0,
        _ => unreachable!(),
    };
    out.extend_from_slice(&bytes[start..]);
}

fn emit_unsigned(out: &mut Vec<u8>, value: u32) {
    let width = if value <= 0x7f {
        1
    } else if value <= 0x3fff {
        2
    } else {
        4
    };
    emit_number(out, value, width);
}

fn emit_signed(out: &mut Vec<u8>, value: i32) {
    let (bits, width) = if (-64..64).contains(&value) {
        (6, 1)
    } else if (-8192..8192).contains(&value) {
        (13, 2)
    } else {
        (28, 4)
    };
    let payload = (((value as u32) & ((1 << bits) - 1)) << 1) | u32::from(value < 0);
    emit_number(out, payload, width);
}

fn emit_token(out: &mut Vec<u8>, token: u32) {
    let tag = match token >> 24 {
        2 => 0,
        1 => 1,
        0x1b => 2,
        _ => unreachable!(),
    };
    emit_unsigned(out, ((token & 0x00ff_ffff) << 2) | tag);
}

fn emit_type(out: &mut Vec<u8>, arena: &TypeSigArena, ty: TypeId) {
    match arena.get(ty).unwrap() {
        TypeSig::Primitive(Primitive::Void) => out.push(1),
        TypeSig::Primitive(Primitive::TypedByRef) => out.push(0x16),
        TypeSig::Primitive(primitive) => out.push(
            PRIMITIVES
                .iter()
                .find(|(_, item)| item == primitive)
                .unwrap()
                .0,
        ),
        TypeSig::Named(NamedType { token, value_type }) => {
            out.push(if *value_type { 0x11 } else { 0x12 });
            emit_token(out, *token);
        }
        TypeSig::Var(index) | TypeSig::MVar(index) => {
            out.push(if matches!(arena.get(ty), Some(TypeSig::Var(_))) {
                0x13
            } else {
                0x1e
            });
            emit_unsigned(out, *index);
        }
        TypeSig::SzArray(child)
        | TypeSig::Ptr(child)
        | TypeSig::ByRef(child)
        | TypeSig::Pinned(child) => {
            let code = match arena.get(ty).unwrap() {
                TypeSig::SzArray(_) => 0x1d,
                TypeSig::Ptr(_) => 0x0f,
                TypeSig::ByRef(_) => 0x10,
                TypeSig::Pinned(_) => 0x45,
                _ => unreachable!(),
            };
            out.push(code);
            emit_type(out, arena, *child);
        }
        TypeSig::Array { element, shape } => {
            out.push(0x14);
            emit_type(out, arena, *element);
            emit_unsigned(out, shape.rank);
            emit_unsigned(out, shape.sizes.len() as u32);
            for size in &shape.sizes {
                emit_unsigned(out, *size);
            }
            emit_unsigned(out, shape.lower_bounds.len() as u32);
            for bound in &shape.lower_bounds {
                emit_signed(out, *bound);
            }
        }
        TypeSig::GenericInst { base, arguments } => {
            out.extend([0x15, if base.value_type { 0x11 } else { 0x12 }]);
            emit_token(out, base.token);
            emit_unsigned(out, arguments.len() as u32);
            for argument in arguments {
                emit_type(out, arena, *argument);
            }
        }
        TypeSig::FnPtr(method) => {
            out.push(0x1b);
            emit_method(out, arena, method);
        }
        TypeSig::Modifier {
            required,
            token,
            ty,
        } => {
            out.push(if *required { 0x1f } else { 0x20 });
            emit_token(out, *token);
            emit_type(out, arena, *ty);
        }
    }
}

const CONVENTIONS: &[(u8, CallingConvention)] = &[
    (0, CallingConvention::Default),
    (1, CallingConvention::Cdecl),
    (2, CallingConvention::Stdcall),
    (3, CallingConvention::Thiscall),
    (4, CallingConvention::Fastcall),
    (5, CallingConvention::Vararg),
    (9, CallingConvention::Unmanaged),
    (11, CallingConvention::NativeVararg),
];

fn emit_method(out: &mut Vec<u8>, arena: &TypeSigArena, method: &MethodSig) {
    let convention = CONVENTIONS
        .iter()
        .find(|(_, conv)| *conv == method.convention)
        .unwrap()
        .0;
    let generic = method.generic_arity != 0;
    out.push(
        convention
            | (u8::from(generic) << 4)
            | (u8::from(method.has_this) << 5)
            | (u8::from(method.explicit_this) << 6),
    );
    if generic {
        emit_unsigned(out, method.generic_arity);
    }
    emit_unsigned(out, method.parameters.len() as u32);
    emit_type(out, arena, method.return_type);
    for (index, parameter) in method.parameters.iter().enumerate() {
        if method
            .sentinel
            .is_some_and(|marker| marker.before_parameter == index)
        {
            out.push(0x41);
        }
        emit_type(out, arena, *parameter);
    }
}

fn encode(case: &Decoded<Signature>) -> Vec<u8> {
    let arena = &case.arena;
    let mut out = Vec::new();
    match &case.signature {
        Signature::Method(method) => emit_method(&mut out, arena, method),
        Signature::Field(ty) => {
            out.push(6);
            emit_type(&mut out, arena, *ty);
        }
        Signature::Property(property) => {
            out.push(if property.has_this { 0x28 } else { 0x08 });
            emit_unsigned(&mut out, property.parameters.len() as u32);
            emit_type(&mut out, arena, property.property_type);
            for parameter in &property.parameters {
                emit_type(&mut out, arena, *parameter);
            }
        }
        Signature::Locals(types) | Signature::MethodSpec(types) => {
            out.push(if matches!(case.signature, Signature::Locals(_)) {
                7
            } else {
                0x0a
            });
            emit_unsigned(&mut out, types.len() as u32);
            for ty in types {
                emit_type(&mut out, arena, *ty);
            }
        }
        Signature::Type(ty) => emit_type(&mut out, arena, *ty),
    }
    out
}

struct Generator {
    state: u64,
    arena: TypeSigArena,
}

impl Generator {
    fn choose(&mut self, count: usize) -> usize {
        self.state ^= self.state << 13;
        self.state ^= self.state >> 7;
        self.state ^= self.state << 17;
        self.state as usize % count
    }

    fn token(&mut self) -> u32 {
        let table = [1, 2, 0x1b][self.choose(3)];
        let rid = [1, 31, 32, 4095, 4096, 0x00ff_ffff][self.choose(6)];
        (table << 24) | rid
    }

    fn named(&mut self) -> NamedType {
        NamedType {
            token: self.token(),
            value_type: self.choose(2) == 1,
        }
    }

    fn types(&mut self, count: usize, context: Context, depth: usize) -> Vec<TypeId> {
        (0..count).map(|_| self.ty(context, depth)).collect()
    }

    fn ty(&mut self, context: Context, depth: usize) -> TypeId {
        let variant = self.choose(if depth == 0 { 4 } else { 13 });
        let node = match variant {
            0 => TypeSig::Named(self.named()),
            1 => TypeSig::Var(self.choose(65) as u32),
            2 => TypeSig::MVar(self.choose(65) as u32),
            4 => TypeSig::SzArray(self.ty(Context::Ordinary, depth - 1)),
            5 => TypeSig::Ptr(self.ty(Context::Pointer, depth - 1)),
            6 if context.permits_byref() => TypeSig::ByRef(self.ty(Context::Ordinary, depth - 1)),
            7 if context == Context::Local => {
                TypeSig::Pinned(self.ty(Context::UnpinnedLocal, depth - 1))
            }
            8 => TypeSig::Modifier {
                required: self.choose(2) == 1,
                token: self.token(),
                ty: self.ty(context, depth - 1),
            },
            9 => {
                let base = self.named();
                let arity = 1 + self.choose(3);
                TypeSig::GenericInst {
                    base,
                    arguments: self.types(arity, Context::Ordinary, depth - 1),
                }
            }
            10 => {
                let element = self.ty(Context::Ordinary, depth - 1);
                let rank = 1 + self.choose(4);
                let sizes = (0..self.choose(rank + 1))
                    .map(|_| self.choose(200_000) as u32)
                    .collect();
                let lower_bounds = (0..self.choose(rank + 1))
                    .map(|_| {
                        let cases = [
                            -268_435_456,
                            -8193,
                            -8192,
                            -65,
                            -64,
                            -1,
                            0,
                            63,
                            64,
                            8191,
                            8192,
                            268_435_455,
                        ];
                        cases[self.choose(cases.len())]
                    })
                    .collect();
                TypeSig::Array {
                    element,
                    shape: ArrayShape {
                        rank: rank as u32,
                        sizes,
                        lower_bounds,
                    },
                }
            }
            11 => TypeSig::FnPtr(self.method(depth - 1)),
            12 if context.permits_typed_reference() => TypeSig::Primitive(Primitive::TypedByRef),
            _ if matches!(context, Context::Return | Context::Pointer) && self.choose(4) == 0 => {
                TypeSig::Primitive(Primitive::Void)
            }
            _ => TypeSig::Primitive(PRIMITIVES[self.choose(PRIMITIVES.len())].1),
        };
        self.arena.push(node)
    }

    fn method(&mut self, depth: usize) -> MethodSig {
        let convention = CONVENTIONS[self.choose(CONVENTIONS.len())].1;
        let has_this = self.choose(2) == 1;
        let explicit_this = has_this && self.choose(2) == 1;
        let generic_arity = self.choose(5) as u32;
        let count = self.choose(5);
        let sentinel = (count > 0
            && matches!(
                convention,
                CallingConvention::Vararg | CallingConvention::NativeVararg
            ))
        .then(|| Sentinel {
            before_parameter: self.choose(count),
        });
        let return_type = self.ty(Context::Return, depth);
        let parameters = self.types(count, Context::Parameter, depth);
        MethodSig {
            convention,
            has_this,
            explicit_this,
            generic_arity,
            return_type,
            parameters,
            sentinel,
        }
    }

    fn signature(&mut self, root: Root) -> Decoded<Signature> {
        let count = self.choose(5);
        let signature = match root {
            Root::Method => Signature::Method(self.method(5)),
            Root::Field => Signature::Field(self.ty(Context::Field, 5)),
            Root::Property => Signature::Property(PropertySig {
                has_this: self.choose(2) == 1,
                property_type: self.ty(Context::Parameter, 5),
                parameters: self.types(count, Context::Parameter, 5),
            }),
            Root::Locals => Signature::Locals(self.types(count, Context::Local, 5)),
            Root::Type => Signature::Type(self.ty(Context::Ordinary, 5)),
            Root::MethodSpec => Signature::MethodSpec(self.types(count + 1, Context::Ordinary, 5)),
        };
        Decoded {
            arena: std::mem::take(&mut self.arena),
            signature,
        }
    }
}

#[test]
fn ten_thousand_seeded_signatures_round_trip_through_independent_encoder() {
    let roots = [
        Root::Method,
        Root::Field,
        Root::Property,
        Root::Locals,
        Root::Type,
        Root::MethodSpec,
    ];
    let mut generator = Generator {
        state: 0xb1eb_8eb7_cabe_0579,
        arena: TypeSigArena::default(),
    };
    for index in 0..10_000 {
        let root = roots[index % roots.len()];
        let expected = generator.signature(root);
        let bytes = encode(&expected);
        let decoded = decode(root, &bytes)
            .unwrap_or_else(|error| panic!("{root:?} seed {index}, {bytes:02x?}: {error:?}"));
        assert_eq!(decoded, expected, "{root:?} seed {index}, {bytes:02x?}");
        assert_eq!(encode(&decoded), bytes);
    }
}
