use aletheia_core::arch::ArchId;
use aletheia_core::cancellation::Cancellation;
use aletheia_core::types::{
    Bitfield, CharUnit, Convention, EnumValue, FunctionType, LibraryError, LibraryId, LibraryLayer,
    LibrarySource, LibraryTarget, Lookup, Member, NamedType, Origin, Parameter, Record, RecordKind,
    RuntimeScheme, Sign, TypeId, TypeIdentity, TypeIdentityError, TypeKind, TypeLibrary, TypeRef,
    TypeStore, layout, print,
};

#[path = "../../test-support/mutations.rs"]
mod mutations;

const X64: ArchId = ArchId::X86_64;
const X86: ArchId = ArchId::X86_32;

fn ty(library: u16, id: u32) -> TypeRef {
    TypeRef {
        library: LibraryId(library),
        id: TypeId(id),
    }
}

fn local(id: u32) -> TypeRef {
    ty(1, id)
}

fn named(name: &str, kind: TypeKind) -> NamedType {
    NamedType {
        name: Some(name.into()),
        kind,
        origin: Origin::Builtin {},
    }
}

fn library(id: u16, arch: ArchId, types: Vec<NamedType>) -> TypeLibrary {
    TypeLibrary::new(
        LibraryId(id),
        "layout fixtures",
        "1",
        LibraryTarget {
            arch,
            pointer_bytes: arch.address_bytes() as u8,
            abi: "msvc".into(),
        },
        LibrarySource {
            kind: LibraryLayer::Builtin,
            identity: "known-source".into(),
        },
        types,
    )
}

fn store(arch: ArchId, types: Vec<NamedType>) -> TypeStore {
    let mut store = TypeStore::default();
    store
        .insert(LibraryLayer::Builtin, library(1, arch, types))
        .unwrap();
    store
}

fn uint(bytes: u8) -> TypeKind {
    TypeKind::Int {
        bytes,
        sign: Sign::Unsigned,
    }
}

fn member(name: &str, id: u32) -> Member {
    Member {
        name: Some(name.into()),
        offset: None,
        ty: local(id),
        bitfield: None,
    }
}

fn bitfield(name: Option<&str>, id: u32, width: u16) -> Member {
    Member {
        name: name.map(str::to_owned),
        offset: None,
        ty: local(id),
        bitfield: Some(Bitfield { width, lsb: None }),
    }
}

fn record(packing: Option<u8>, members: Vec<Member>) -> Record {
    Record {
        record_kind: RecordKind::Struct,
        byte_size: None,
        packing,
        members,
        bases: Vec::new(),
        vtable: None,
        complete: true,
    }
}

#[test]
fn type_identities_rebind_recursive_types_across_library_and_type_numbers() {
    let node = |library, pointer, value| {
        let mut next = member("next", 0);
        next.ty = ty(library, pointer);
        let mut data = member("data", 0);
        data.ty = ty(library, value);
        named("Node", TypeKind::Record(record(None, vec![next, data])))
    };
    let pointer = |library, id| {
        named(
            "Node_ptr",
            TypeKind::Pointer {
                target: ty(library, id),
                bytes: 8,
            },
        )
    };
    let original = store(
        X64,
        vec![node(1, 1, 2), pointer(1, 0), named("value", uint(4))],
    );
    let identity = original
        .type_identity(local(0), Cancellation::NEVER)
        .unwrap();
    let identity: TypeIdentity =
        serde_json::from_str(&serde_json::to_string(&identity).unwrap()).unwrap();
    assert!(identity.is_valid());

    let mut reloaded = TypeStore::default();
    let mut rebuilt_node = node(9, 2, 0);
    rebuilt_node.origin = Origin::Analyst {
        op_id: "different-provenance".into(),
    };
    reloaded
        .insert(
            LibraryLayer::Shared,
            library(
                9,
                X64,
                vec![named("value", uint(4)), rebuilt_node, pointer(9, 1)],
            ),
        )
        .unwrap();
    reloaded
        .insert(
            LibraryLayer::Project,
            library(
                7,
                X64,
                vec![node(7, 1, 2), pointer(7, 0), named("value", uint(8))],
            ),
        )
        .unwrap();
    assert_eq!(
        reloaded
            .type_identity(ty(9, 1), Cancellation::NEVER)
            .unwrap(),
        identity
    );
    assert_ne!(
        reloaded
            .type_identity(ty(7, 0), Cancellation::NEVER)
            .unwrap(),
        identity
    );
    assert_eq!(
        reloaded.lookup("Node", X64),
        Lookup::Found {
            selected: ty(7, 0),
            shadowed: vec![ty(9, 1)],
        }
    );
    assert_eq!(
        reloaded
            .resolve_type_identity(&identity, Cancellation::NEVER)
            .unwrap(),
        Lookup::Found {
            selected: ty(9, 1),
            shadowed: Vec::new(),
        }
    );
}

#[test]
fn type_identities_ignore_acyclic_sharing_and_find_unnamed_types() {
    let scalar = || NamedType {
        name: None,
        kind: uint(4),
        origin: Origin::Builtin {},
    };
    let original = store(
        X64,
        vec![
            scalar(),
            named(
                "Pair",
                TypeKind::Record(record(None, vec![member("left", 0), member("right", 0)])),
            ),
        ],
    );
    let other = store(
        X64,
        vec![
            scalar(),
            scalar(),
            named(
                "Pair",
                TypeKind::Record(record(None, vec![member("left", 0), member("right", 1)])),
            ),
        ],
    );
    assert_eq!(
        original
            .type_identity(local(1), Cancellation::NEVER)
            .unwrap(),
        other.type_identity(local(2), Cancellation::NEVER).unwrap(),
    );
    let identity = original
        .type_identity(local(0), Cancellation::NEVER)
        .unwrap();
    assert_eq!(
        identity.sha256,
        "00a25c3bfd2f042d8668e2df57b06ca4b4ee87848f588b24963a43af1ba329fd",
    );
    assert_eq!(
        other
            .resolve_type_identity(&identity, Cancellation::NEVER)
            .unwrap(),
        Lookup::Ambiguous {
            candidates: vec![local(0), local(1)],
            shadowed: Vec::new()
        },
    );
    let x86 = store(X86, vec![scalar()]);
    assert_ne!(
        x86.type_identity(local(0), Cancellation::NEVER).unwrap(),
        identity
    );
    assert_eq!(
        x86.resolve_type_identity(&identity, Cancellation::NEVER)
            .unwrap(),
        Lookup::Missing
    );
}

#[test]
fn type_identity_errors_preserve_missing_dependencies_and_bounded_work() {
    let incomplete = store(
        X64,
        vec![named("missing", TypeKind::Typedef { target: ty(99, 0) })],
    );
    assert!(matches!(
        incomplete.type_identity(local(0), Cancellation::NEVER),
        Err(TypeIdentityError::MissingReference(missing)) if missing == ty(99, 0)
    ));
    let mut chain: Vec<_> = (1..=129)
        .map(|next| {
            named(
                "nested",
                TypeKind::Typedef {
                    target: local(next),
                },
            )
        })
        .collect();
    chain.push(named("done", uint(4)));
    let deep = store(X64, chain);
    assert!(matches!(
        deep.type_identity(local(0), Cancellation::NEVER),
        Err(TypeIdentityError::Budget)
    ));
    assert!(matches!(
        deep.type_identity(local(0), Cancellation::new(&|| true)),
        Err(TypeIdentityError::Cancelled(_)),
    ));
    let mut identity = deep.type_identity(local(129), Cancellation::NEVER).unwrap();
    identity.sha256.replace_range(..1, "A");
    assert!(matches!(
        deep.resolve_type_identity(&identity, Cancellation::NEVER),
        Err(TypeIdentityError::InvalidIdentity),
    ));
}

#[test]
fn msvc_layout_matches_x86_and_x64_compiler_probes() {
    // These expectations were checked with MSVC cl.exe targeting x86 and x64.
    for arch in [X86, X64] {
        let pointer_size = u64::from(arch.address_bytes());
        let record = record(None, vec![member("a", 0), member("b", 1)]);
        let mut packed = record.clone();
        packed.packing = Some(1);
        let with_pointer = Record {
            members: vec![member("a", 0), member("p", 4), member("b", 0)],
            ..record.clone()
        };
        let store = store(
            arch,
            vec![
                named(
                    "char",
                    TypeKind::Char {
                        unit: CharUnit::Ansi,
                    },
                ),
                named("int64_t", uint(8)),
                named("Default", TypeKind::Record(record)),
                named("Packed", TypeKind::Record(packed)),
                named(
                    "Pointer",
                    TypeKind::Pointer {
                        target: local(0),
                        bytes: pointer_size as u8,
                    },
                ),
                named("WithPointer", TypeKind::Record(with_pointer)),
            ],
        );
        let default = layout::msvc(&store, local(2), arch).unwrap();
        assert_eq!(
            (default.size, default.alignment, default.members[1].offset),
            (16, 8, 8)
        );
        let packed = layout::msvc(&store, local(3), arch).unwrap();
        assert_eq!(
            (packed.size, packed.alignment, packed.members[1].offset),
            (9, 1, 1)
        );
        let pointer = layout::msvc(&store, local(5), arch).unwrap();
        assert_eq!(
            (pointer.size, pointer.alignment, pointer.members[1].offset),
            (3 * pointer_size, pointer_size, pointer_size)
        );
    }
}

#[test]
fn msvc_bitfields_share_units_and_apply_zero_width_barriers() {
    let fields = vec![
        bitfield(Some("a"), 1, 13),
        bitfield(Some("b"), 2, 3),
        bitfield(Some("c"), 1, 1),
        bitfield(Some("d"), 3, 1),
        member("e", 0),
    ];
    let leading_zero = vec![bitfield(None, 3, 0), member("c", 0)];
    let ordinary_zero = vec![member("a", 0), bitfield(None, 3, 0), member("b", 0)];
    let after_bit = vec![
        bitfield(Some("a"), 0, 1),
        bitfield(None, 3, 0),
        member("b", 0),
    ];
    let trailing_bit = after_bit[..2].to_vec();
    let union_zero = Record {
        record_kind: RecordKind::Union,
        ..record(None, after_bit.clone())
    };
    let store = store(
        X64,
        vec![
            named("unsigned char", uint(1)),
            named("unsigned short", uint(2)),
            named(
                "signed short",
                TypeKind::Int {
                    bytes: 2,
                    sign: Sign::Signed,
                },
            ),
            named("unsigned int", uint(4)),
            named("Mixed", TypeKind::Record(record(None, fields))),
            named("LeadingZero", TypeKind::Record(record(None, leading_zero))),
            named(
                "OrdinaryZero",
                TypeKind::Record(record(None, ordinary_zero)),
            ),
            named(
                "AfterBit",
                TypeKind::Record(record(None, after_bit.clone())),
            ),
            named("TrailingBit", TypeKind::Record(record(None, trailing_bit))),
            named("UnionZero", TypeKind::Record(union_zero)),
            named(
                "PackedAfterBit",
                TypeKind::Record(record(Some(1), after_bit)),
            ),
        ],
    );
    let mixed = layout::msvc(&store, local(4), X64).unwrap();
    assert_eq!((mixed.size, mixed.alignment), (12, 4));
    assert_eq!(
        mixed
            .members
            .iter()
            .map(|m| (m.offset, m.bit_offset))
            .collect::<Vec<_>>(),
        [
            (0, Some(0)),
            (0, Some(13)),
            (2, Some(0)),
            (4, Some(0)),
            (8, None)
        ]
    );
    for (id, size, alignment, last_offset) in [
        (5, 1, 1, 0),
        (6, 2, 1, 1),
        (7, 8, 4, 4),
        (8, 4, 4, 4),
        (9, 4, 4, 0),
        (10, 2, 1, 1),
    ] {
        let result = layout::msvc(&store, local(id), X64).unwrap();
        assert_eq!(
            (
                result.size,
                result.alignment,
                result.members.last().unwrap().offset
            ),
            (size, alignment, last_offset)
        );
    }
}

#[test]
fn layout_checks_declared_offsets_sizes_bit_offsets_and_overflow() {
    let valid = Record {
        byte_size: Some(8),
        members: vec![
            member("a", 0),
            Member {
                offset: Some(4),
                ..member("b", 1)
            },
        ],
        ..record(None, vec![])
    };
    let mut wrong_offset = valid.clone();
    wrong_offset.members[1].offset = Some(1);
    let wrong_size = Record {
        byte_size: Some(7),
        ..valid.clone()
    };
    let wrong_bit_offset = Member {
        bitfield: Some(Bitfield {
            width: 1,
            lsb: Some(1),
        }),
        ..member("flag", 1)
    };
    let store = store(
        X64,
        vec![
            named("uint8_t", uint(1)),
            named("uint32_t", uint(4)),
            named("Valid", TypeKind::Record(valid)),
            named("WrongOffset", TypeKind::Record(wrong_offset)),
            named("WrongSize", TypeKind::Record(wrong_size)),
            named(
                "WrongBit",
                TypeKind::Record(record(None, vec![wrong_bit_offset])),
            ),
            named(
                "ArrayOverflow",
                TypeKind::Array {
                    element: local(1),
                    count: Some(u64::MAX),
                },
            ),
            named("Huge", TypeKind::Unknown { bytes: u64::MAX }),
            named(
                "OffsetOverflow",
                TypeKind::Record(record(None, vec![member("huge", 7), member("b", 1)])),
            ),
        ],
    );
    assert_eq!(layout::msvc(&store, local(2), X64).unwrap().size, 8);
    assert_eq!(
        layout::msvc(&store, local(3), X64),
        Err(layout::LayoutError::Offset {
            member: 1,
            declared: 1,
            computed: 4
        })
    );
    assert_eq!(
        layout::msvc(&store, local(4), X64),
        Err(layout::LayoutError::RecordSize {
            declared: 7,
            computed: 8
        })
    );
    assert_eq!(
        layout::msvc(&store, local(5), X64),
        Err(layout::LayoutError::BitOffset {
            member: 0,
            declared: 1,
            computed: 0
        })
    );
    for id in [6, 8] {
        assert_eq!(
            layout::msvc(&store, local(id), X64),
            Err(layout::LayoutError::Overflow)
        );
    }
}

#[test]
fn layout_allows_pointer_cycles_and_refuses_by_value_cycles() {
    let store = store(
        X64,
        vec![
            named(
                "Node",
                TypeKind::Record(record(None, vec![member("next", 1)])),
            ),
            named(
                "NodePointer",
                TypeKind::Pointer {
                    target: local(0),
                    bytes: 8,
                },
            ),
            named(
                "Invalid",
                TypeKind::Record(record(None, vec![member("self_", 3)])),
            ),
            named(
                "InvalidArray",
                TypeKind::Array {
                    element: local(2),
                    count: Some(2),
                },
            ),
        ],
    );
    assert_eq!(layout::msvc(&store, local(0), X64).unwrap().size, 8);
    assert_eq!(
        layout::msvc(&store, local(2), X64),
        Err(layout::LayoutError::Recursive(local(2)))
    );
    assert_eq!(
        print::definition(&store, local(0)).unwrap(),
        "struct Node {\n    struct Node *next;\n};"
    );
}

#[test]
fn layered_lookup_reports_shadowing_and_win32_ambiguity() {
    let mut store = TypeStore::default();
    for (id, layer, arch) in [
        (2, LibraryLayer::Win32, X64),
        (1, LibraryLayer::Builtin, X64),
        (4, LibraryLayer::Project, X64),
        (3, LibraryLayer::Win32, X86),
        (5, LibraryLayer::Win32, X64),
    ] {
        store
            .insert(layer, library(id, arch, vec![named("POINT", uint(4))]))
            .unwrap();
    }
    assert_eq!(
        store.lookup("POINT", X64),
        Lookup::Found {
            selected: ty(4, 0),
            shadowed: vec![ty(2, 0), ty(5, 0), ty(1, 0)],
        }
    );
    assert_eq!(
        store.lookup_win32("POINT", X64),
        Lookup::Ambiguous {
            candidates: vec![ty(2, 0), ty(5, 0)],
            shadowed: vec![],
        }
    );
    assert_eq!(
        store.lookup_win32("POINT", X86),
        Lookup::Found {
            selected: ty(3, 0),
            shadowed: vec![],
        }
    );
    assert_eq!(store.lookup_win32("PPOINT", X64), Lookup::Missing);
    assert!(matches!(
        store.insert(LibraryLayer::Project, library(4, X64, vec![])),
        Err(LibraryError::LibraryId(LibraryId(4)))
    ));
}

#[test]
fn printer_preserves_declarator_precedence_and_sanitizes_names() {
    let store = store(
        X64,
        vec![
            named(
                "int32_t",
                TypeKind::Int {
                    bytes: 4,
                    sign: Sign::Signed,
                },
            ),
            named(
                "array",
                TypeKind::Array {
                    element: local(0),
                    count: Some(8),
                },
            ),
            named(
                "pointer",
                TypeKind::Pointer {
                    target: local(1),
                    bytes: 8,
                },
            ),
            named(
                "callback",
                TypeKind::Function(FunctionType {
                    ret: local(0),
                    params: vec![Parameter {
                        name: Some("arg".into()),
                        ty: local(0),
                    }],
                    convention: Convention::X86Stdcall,
                    variadic: false,
                    noreturn: false,
                }),
            ),
            named(
                "fnptr",
                TypeKind::Pointer {
                    target: local(3),
                    bytes: 8,
                },
            ),
            named(
                "callback_array",
                TypeKind::Array {
                    element: local(4),
                    count: Some(3),
                },
            ),
            named(
                "NS::odd-name",
                TypeKind::Record(record(Some(1), vec![member("switch", 2)])),
            ),
            named(
                "Status",
                TypeKind::Enum {
                    underlying: local(0),
                    values: vec![EnumValue {
                        name: "STATUS_NEGATIVE".into(),
                        bits: 0xffff_ffff,
                    }],
                },
            ),
        ],
    );
    assert_eq!(
        print::declaration(&store, local(2), Some("row")).unwrap(),
        "int32_t (*row)[8]"
    );
    assert_eq!(
        print::declaration(&store, local(5), Some("table")).unwrap(),
        "int32_t (__stdcall *table[3])(int32_t arg)"
    );
    assert_eq!(
        print::declaration(&store, local(4), None).unwrap(),
        "int32_t (__stdcall *)(int32_t arg)"
    );
    let definition = print::definition(&store, local(6)).unwrap();
    assert!(definition.starts_with("#pragma pack(push, 1)\nstruct type_"));
    assert!(definition.contains("int32_t (*type_") && definition.contains(")[8];"));
    assert!(!definition.contains("odd-name") && !definition.contains("switch"));
    assert_eq!(definition, print::definition(&store, local(6)).unwrap());
    assert_eq!(
        print::definition(&store, local(7)).unwrap(),
        "typedef int32_t Status;\n#define STATUS_NEGATIVE ((Status)UINT64_C(0xffffffff))"
    );
}

#[test]
fn stable_library_json_round_trips_all_origins_and_rejects_unknown_fields() {
    let origins = [
        Origin::Builtin {},
        Origin::Win32 {
            qualified_name: "Win32.Test.POINT".into(),
            token: 1,
        },
        Origin::Pdb {
            guid: [0xab; 16],
            age: 2,
            type_index: 0x1002,
        },
        Origin::Dwarf { die: u64::MAX },
        Origin::Header {
            sha256: "ab".repeat(32),
            line: 5,
        },
        Origin::Analyst {
            op_id: "op-1".into(),
        },
        Origin::Rtti {
            locator_rva: 0x2000,
        },
        Origin::Runtime {
            scheme: RuntimeScheme::Objc,
            rva: 0x3000,
        },
        Origin::Library {
            name: "test".into(),
            version: "1".into(),
            digest: "ab".repeat(32),
        },
        Origin::Inferred {
            function_rva: 0x1000,
            first_va: 0x140001001,
        },
    ];
    let mut types: Vec<_> = origins
        .into_iter()
        .map(|origin| NamedType {
            name: None,
            kind: TypeKind::Void {},
            origin,
        })
        .collect();
    types.push(named(
        "Complete",
        TypeKind::Record(record(None, vec![member("field", 10)])),
    ));
    let lib = library(1, X64, types);
    let bytes = lib.to_json().unwrap();
    assert_eq!(TypeLibrary::from_json(&bytes).unwrap(), lib);
    assert_eq!(
        TypeLibrary::from_json(&bytes).unwrap().to_json().unwrap(),
        bytes
    );
    assert_eq!(
        serde_json::to_value(ty(2, 0x1234)).unwrap(),
        serde_json::json!({"library":2,"id":4660})
    );

    let mut value = serde_json::to_value(&lib).unwrap();
    value["types"][10]["kind"]["extra"] = serde_json::json!(true);
    assert!(matches!(
        TypeLibrary::from_json(&serde_json::to_vec(&value).unwrap()),
        Err(LibraryError::Json(_))
    ));
    for field in ["kind", "origin"] {
        let mut value = serde_json::to_value(&lib).unwrap();
        value["types"][0][field]["extra"] = serde_json::json!(true);
        assert!(
            matches!(
                TypeLibrary::from_json(&serde_json::to_vec(&value).unwrap()),
                Err(LibraryError::Json(_))
            ),
            "{field} accepted an unknown field"
        );
    }
    let mut value = serde_json::to_value(&lib).unwrap();
    value["schema_version"] = serde_json::json!(2);
    assert!(matches!(
        TypeLibrary::from_json(&serde_json::to_vec(&value).unwrap()),
        Err(LibraryError::Schema(2))
    ));
    let mut invalid = lib.clone();
    invalid.types.push(named(
        "bad",
        TypeKind::Pointer {
            target: local(1000),
            bytes: 8,
        },
    ));
    assert!(matches!(invalid.to_json(), Err(LibraryError::Reference(r)) if r == local(1000)));

    let mut rejected = 0;
    for changed in mutations::byte_mutations(&bytes, 1024, 0xdede_a4f0_c21b_6017) {
        if let Ok(lib) = TypeLibrary::from_json(&changed) {
            assert_eq!(
                TypeLibrary::from_json(&lib.to_json().unwrap()).unwrap(),
                lib
            );
        } else {
            rejected += 1;
        }
    }
    assert!(rejected > 512);
}
