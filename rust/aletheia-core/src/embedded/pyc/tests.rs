use super::*;
use crate::image::FileSpan;
use marshal::{Bytes, Error, Integer, Limits, Value};
use serde_json::{Value as Json, json};

const SOURCE: &str =
    include_str!("../../../tests/fixtures/embedded/pyc/py_basic.cpython-312.pyc.hex");
const BASELINE: &str =
    include_str!("../../../tests/fixtures/embedded/pyc/py_basic.cpython-312.dis.json");

fn fixture() -> Vec<u8> {
    SOURCE
        .split_whitespace()
        .flat_map(|line| {
            (0..line.len())
                .step_by(2)
                .map(move |offset| u8::from_str_radix(&line[offset..offset + 2], 16).unwrap())
        })
        .collect()
}

#[test]
fn header_recognizes_the_declared_versions_and_header_layouts() {
    for (magic, version) in [
        (62211u16, PythonVersion::Py27),
        (3413, PythonVersion::Py38),
        (3425, PythonVersion::Py39),
        (3439, PythonVersion::Py310),
        (3495, PythonVersion::Py311),
        (3531, PythonVersion::Py312),
        (3571, PythonVersion::Py313),
        (3627, PythonVersion::Py314),
    ] {
        let mut input = magic.to_le_bytes().to_vec();
        input.extend(b"\r\n");
        input.extend([0; 12]);
        let parsed = header(&input).unwrap();
        assert_eq!(parsed.version, version);
        assert_eq!(
            parsed.body_offset,
            if version == PythonVersion::Py27 {
                8
            } else {
                16
            }
        );
        assert_eq!(
            parsed.invalidation,
            Invalidation::Timestamp {
                modified: 0,
                source_size: (version != PythonVersion::Py27).then_some(0)
            }
        );
        if version != PythonVersion::Py312 {
            assert_eq!(
                read_312(&input, &Limits::default(), Cancellation::NEVER),
                Err(PycError::UnsupportedVersion(version))
            );
        }
        for end in 0..parsed.body_offset {
            assert!(header(&input[..end]).is_err());
        }
    }
    let mut input = fixture();
    assert!(matches!(
        header(&input).unwrap().invalidation,
        Invalidation::Hash { checked: true, .. }
    ));
    input[4] = 1;
    assert!(matches!(
        header(&input).unwrap().invalidation,
        Invalidation::Hash { checked: false, .. }
    ));
    input[4] = 4;
    assert_eq!(header(&input), Err(HeaderError::InvalidFlags(4)));
    input[3] = 0xff;
    assert!(matches!(header(&input), Err(HeaderError::UnknownMagic(_))));
}

#[test]
fn listing_matches_cpython_dis_for_nested_code() {
    let bytes = fixture();
    let (_, doc) = read_312(&bytes, &Limits::default(), Cancellation::NEVER).unwrap();
    let mut codes = doc
        .nodes()
        .filter_map(|(_, node)| {
            if let Value::Code(code) = &node.value {
                Some((node.source.offset, code))
            } else {
                None
            }
        })
        .collect::<Vec<_>>();
    codes.sort_by_key(|(offset, _)| *offset);
    let rendered: Vec<_> = codes
        .into_iter()
        .map(|(_, code)| {
            let Value::Text(name) = &doc.resolve(code.qualified_name).unwrap().value else {
                panic!("code name")
            };
            let Value::Bytes(bytecode) = &doc.resolve(code.bytecode).unwrap().value else {
                panic!("code bytes")
            };
            let rows = disasm::list_312(bytecode, Cancellation::NEVER).unwrap();
            let listing: Vec<_> = rows.into_iter().map(|row| {
            assert_eq!(row.source.offset, bytecode.source.offset + row.offset as u64);
            assert_eq!(row.source.bytes(&bytes).unwrap()[0], row.opcode);
            json!({"offset": row.offset, "opcode": row.opcode, "name": row.name, "arg": row.arg})
        }).collect();
            json!({"name": name.utf8().unwrap(), "instructions": listing})
        })
        .collect();
    let expected: Json = serde_json::from_str(BASELINE).unwrap();
    assert_eq!(expected["cpython"], "3.12.10");
    assert_eq!(json!(rendered), expected["code_objects"]);
}

#[test]
fn marshal_scalar_tag_values_and_text_spans() {
    let read = |bytes| marshal::read(bytes, &Limits::default(), Cancellation::NEVER).unwrap();
    for (input, expected) in [
        (&b"N"[..], Value::None),
        (&b"S"[..], Value::StopIteration),
        (&b"."[..], Value::Ellipsis),
        (&b"F"[..], Value::Bool(false)),
        (&b"T"[..], Value::Bool(true)),
        (
            &b"i\xff\xff\xff\xff"[..],
            Value::Integer(Integer::Small(-1)),
        ),
        (
            &b"I\x01\x00\x00\x00\x01\x00\x00\x00"[..],
            Value::Integer(Integer::Small(0x1_0000_0001)),
        ),
        (&b"f\x031.5"[..], Value::Float(1.5f64.to_bits())),
        (
            &b"g\x00\x00\x00\x00\x00\x00\xf8\x3f"[..],
            Value::Float(1.5f64.to_bits()),
        ),
        (
            &b"x\x031.5\x04-2.0"[..],
            Value::Complex {
                real: 1.5f64.to_bits(),
                imaginary: (-2.0f64).to_bits(),
            },
        ),
        (
            &b"y\x00\x00\x00\x00\x00\x00\xf8\x3f\x00\x00\x00\x00\x00\x00\x00\xc0"[..],
            Value::Complex {
                real: 1.5f64.to_bits(),
                imaginary: (-2.0f64).to_bits(),
            },
        ),
    ] {
        let value = read(input);
        assert_eq!(value.root().unwrap().value, expected);
        assert_eq!(
            value.root().unwrap().source,
            FileSpan {
                offset: 0,
                length: input.len() as u64
            }
        );
    }
    let input = b"l\xfe\xff\xff\xff\x01\x00\x02\x00";
    let value = read(input);
    let Value::Integer(Integer::Long {
        negative,
        digits_le,
    }) = &value.root().unwrap().value
    else {
        panic!("long integer")
    };
    assert!(*negative);
    assert_eq!(digits_le.data, [1, 0, 2, 0]);
    assert_eq!(digits_le.source.bytes(input), Some(digits_le.data));
    for (input, interned) in [
        (&b"t\x01\x00\x00\x00A"[..], true),
        (&b"u\x01\x00\x00\x00A"[..], false),
        (&b"A\x01\x00\x00\x00A"[..], true),
        (&b"a\x01\x00\x00\x00A"[..], false),
        (&b"Z\x01A"[..], true),
        (&b"z\x01A"[..], false),
    ] {
        let value = read(input);
        let Value::Text(text) = &value.root().unwrap().value else {
            panic!("text")
        };
        assert_eq!(text.interned, interned);
        assert_eq!(text.utf8(), Some("A"));
        assert_eq!(text.bytes.source.bytes(input), Some(&b"A"[..]));
    }
    let value = read(b"u\x03\x00\x00\x00\xed\xa0\x80");
    let Value::Text(text) = &value.root().unwrap().value else {
        panic!("surrogate text")
    };
    assert_eq!(text.utf8(), None);
    assert_eq!(text.bytes.data, b"\xed\xa0\x80");
}

#[test]
fn marshal_collections_reference_slots_and_limits_are_checked() {
    fn read(input: &[u8]) -> Result<marshal::Document<'_>, Error> {
        marshal::read(input, &Limits::default(), Cancellation::NEVER)
    }
    let limits = Limits::default();
    for (tag, expected) in [
        (b'(', "tuple"),
        (b'[', "list"),
        (b'<', "set"),
        (b'>', "frozenset"),
    ] {
        let input = [tag, 1, 0, 0, 0, b'N'];
        let doc = read(&input).unwrap();
        let (kind, children) = match &doc.root().unwrap().value {
            Value::Tuple(children) => ("tuple", children),
            Value::List(children) => ("list", children),
            Value::Set(children) => ("set", children),
            Value::FrozenSet(children) => ("frozenset", children),
            _ => panic!("collection"),
        };
        assert_eq!(kind, expected);
        assert_eq!(doc.get(children[0]).unwrap().value, Value::None);
    }
    let doc = read(b"{NF0").unwrap();
    let Value::Dictionary(entries) = &doc.root().unwrap().value else {
        panic!("dictionary")
    };
    assert_eq!(doc.get(entries[0].0).unwrap().value, Value::None);
    assert_eq!(doc.get(entries[0].1).unwrap().value, Value::Bool(false));

    let doc = read(b")\x02\xf3\x01\x00\x00\x00Ar\x00\x00\x00\x00").unwrap();
    let Value::Tuple(items) = &doc.root().unwrap().value else {
        panic!("tuple")
    };
    assert_eq!(doc.get(items[1]).unwrap().value, Value::Reference(items[0]));
    assert_eq!(doc.resolve(items[1]), doc.get(items[0]));
    assert_eq!(
        read(b"r\x00\x00\x00\x00"),
        Err(Error::InvalidReference { at: 0, index: 0 })
    );
    assert_eq!(
        read(b"\xa9\x01r\x00\x00\x00\x00"),
        Err(Error::InvalidReference { at: 2, index: 0 })
    );
    assert_eq!(read(b"{N0"), Err(Error::InvalidTag { at: 2, tag: b'0' }));
    assert_eq!(read(b"N?"), Err(Error::TrailingBytes { at: 1 }));
    assert_eq!(read(b"\x00"), Err(Error::InvalidTag { at: 0, tag: 0 }));
    assert_eq!(
        read(b"s\xff\xff\xff\xff"),
        Err(Error::InvalidLength { at: 1 })
    );
    assert_eq!(read(b"z\x01\xff"), Err(Error::InvalidText { at: 0 }));
    assert_eq!(
        read(b"l\x01\x00\x00\x00\x00\x80"),
        Err(Error::InvalidNumber { at: 0 })
    );
    let mut nested = b")\x01".repeat(63);
    nested.push(b'N');
    assert!(read(&nested).is_ok());
    nested.splice(0..0, *b")\x01");
    assert_eq!(read(&nested), Err(Error::Depth { at: 128 }));
    let count = Limits {
        objects: 1,
        ..limits
    };
    assert_eq!(
        marshal::read(b")\x01N", &count, Cancellation::NEVER),
        Err(Error::Objects { at: 0 })
    );
    assert_eq!(
        marshal::read(b"N", &limits, Cancellation::new(&|| true)),
        Err(Error::Cancelled)
    );
    let mut over_object_budget = vec![b'['];
    over_object_budget.extend(1_000_000u32.to_le_bytes());
    over_object_budget.resize(1_000_005, b'N');
    let oversized_limit = Limits {
        objects: usize::MAX,
        ..limits
    };
    assert_eq!(
        marshal::read(&over_object_budget, &oversized_limit, Cancellation::NEVER),
        Err(Error::Objects { at: 0 })
    );
}

#[test]
fn bytecode_prefix_and_inline_cache_errors_are_bounded() {
    let list = |data: &[u8]| {
        disasm::list_312(
            &Bytes {
                data,
                source: FileSpan {
                    offset: 10,
                    length: data.len() as u64,
                },
            },
            Cancellation::NEVER,
        )
    };
    let rows = list(&[144, 1, 100, 2, 93, 4, 0xff, 0xff, 83, 0]).unwrap();
    assert_eq!(
        rows.iter()
            .map(|row| (row.offset, row.name, row.arg))
            .collect::<Vec<_>>(),
        [
            (0, "EXTENDED_ARG", Some(1)),
            (2, "LOAD_CONST", Some(258)),
            (4, "FOR_ITER", Some(4)),
            (8, "RETURN_VALUE", None),
        ]
    );
    assert_eq!(
        list(&[93, 0]),
        Err(disasm::Error::TruncatedCache { offset: 0 })
    );
    assert_eq!(
        list(&[144, 3]),
        Err(disasm::Error::ArgumentPrefix { offset: 0 })
    );
    assert_eq!(
        list(&[0, 0]),
        Err(disasm::Error::UnexpectedCache { offset: 0 })
    );
    assert_eq!(
        list(&[255, 0]),
        Err(disasm::Error::UnknownOpcode {
            offset: 0,
            opcode: 255
        })
    );
    assert_eq!(list(&[144]), Err(disasm::Error::BytecodeBounds));
}

#[test]
fn mutation_pass_keeps_all_node_spans_within_the_file() {
    let input = fixture();
    for variant in crate::test_mutations::byte_mutations(&input, 2048, 0x492f_500e_aa40_97ec) {
        if let Ok((_, doc)) = read_312(&variant, &Limits::default(), Cancellation::NEVER) {
            for (_, node) in doc.nodes() {
                assert!(node.source.bytes(&variant).is_some());
                if let Value::Code(code) = &node.value {
                    let Value::Bytes(bytes) = &doc.resolve(code.bytecode).unwrap().value else {
                        panic!("code bytes")
                    };
                    let _ = disasm::list_312(bytes, Cancellation::NEVER);
                }
            }
        }
    }
}
