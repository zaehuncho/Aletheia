use super::*;
use std::cell::Cell;
use wasmparser::ExternalKind;

const HEADER: &[u8] = b"\0asm\x01\x00\x00\x00";

fn leb(mut value: u32, out: &mut Vec<u8>) {
    while value >= 0x80 {
        out.push((value as u8 & 0x7f) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn section(module: &mut Vec<u8>, id: u8, payload: &[u8]) -> Range<usize> {
    module.push(id);
    leb(payload.len() as u32, module);
    let begin = module.len();
    module.extend_from_slice(payload);
    begin..module.len()
}

fn core_function(operators: &[u8]) -> Vec<u8> {
    let mut wasm = HEADER.to_vec();
    section(&mut wasm, 1, &[1, 0x60, 0, 0]);
    section(&mut wasm, 3, &[1, 0]);
    let mut code = vec![1];
    leb(1 + operators.len() as u32, &mut code);
    code.push(0); // no local groups
    code.extend(operators);
    section(&mut wasm, 10, &code);
    wasm
}

fn fixture() -> (Vec<u8>, Range<usize>, Range<usize>) {
    let mut wasm = HEADER.to_vec();
    section(&mut wasm, 1, &[1, 0x60, 0, 0]); // [] -> []
    section(&mut wasm, 2, b"\x01\x03env\x04hook\x00\x00");
    section(&mut wasm, 3, &[1, 0]);
    section(&mut wasm, 4, &[1, 0x70, 0, 1]);
    section(&mut wasm, 5, &[1, 1, 1, 2]);
    section(&mut wasm, 6, &[1, 0x7f, 0, 0x41, 7, 0x0b]);
    section(
        &mut wasm,
        7,
        b"\x04\x03run\x00\x01\x03tab\x01\x00\x03mem\x02\x00\x06global\x03\x00",
    );
    section(&mut wasm, 8, &[1]);
    section(
        &mut wasm,
        9,
        &[
            2, 0, 0x41, 0, 0x0b, 1, 1, // active function indices
            5, 0x70, 1, 0xd0, 0x70, 0x0b, // passive reference expression
        ],
    );
    section(&mut wasm, 12, &[2]);
    let code = section(&mut wasm, 10, &[1, 7, 1, 1, 0x7f, 0x41, 1, 0x1a, 0x0b]);
    let data = section(&mut wasm, 11, b"\x02\x00\x41\x00\x0b\x03ABC\x01\x02XY");
    section(
        &mut wasm,
        0,
        b"\x04name\x00\x08\x07fixture\x01\x06\x01\x01\x03run\x02\x06\x01\x01\x01\x00\x01x",
    );
    section(
        &mut wasm,
        0,
        b"\x09producers\x01\x08language\x01\x04Rust\x031.0",
    );
    section(&mut wasm, 0, b"\x04note\xfe\xff");
    (wasm, code, data)
}

#[test]
fn reads_validated_sections_and_exact_file_spans() {
    let (wasm, code, data) = fixture();
    let parsed = read(&wasm, &Limits::default(), Cancellation::NEVER).unwrap();
    assert_eq!(parsed.header.bytes(&wasm), Some(HEADER));
    assert_eq!(parsed.types.len(), 1);
    assert_eq!(
        parsed.types[0].source.bytes(&wasm),
        Some(&b"\x60\x00\x00"[..])
    );
    let ids: Vec<_> = parsed.sections.iter().map(|section| section.id).collect();
    assert_eq!(ids, [1, 2, 3, 4, 5, 6, 7, 8, 9, 12, 10, 11, 0, 0, 0]);
    let mut cursor = HEADER.len() as u64;
    for section in &parsed.sections {
        assert_eq!(section.source.offset, cursor);
        assert_eq!(section.source.bytes(&wasm).unwrap()[0], section.id);
        assert!(section.payload.offset > cursor);
        assert!(section.payload.bytes(&wasm).is_some());
        cursor += section.source.length;
    }
    assert_eq!(cursor as usize, wasm.len());

    assert_eq!(parsed.imported_functions, 1);
    assert_eq!(parsed.imports[0].index, 0);
    assert_eq!(parsed.imports[0].module, "env");
    assert_eq!(parsed.imports[0].name, "hook");
    assert_eq!(parsed.imports[0].ty, TypeRef::Func(0));
    assert_eq!(wasm[parsed.imports[0].offset], 3);

    let function = &parsed.functions[0];
    assert_eq!(function.index, 1);
    assert_eq!(function.type_index, 0);
    assert_eq!(function.body, span(code.start + 2..code.end));
    assert_eq!(
        function.body.bytes(&wasm),
        Some(&b"\x01\x01\x7f\x41\x01\x1a\x0b"[..])
    );
    assert_eq!(
        function.operators.bytes(&wasm),
        Some(&b"\x41\x01\x1a\x0b"[..])
    );
    assert_eq!(parsed.exports[0].value.name, "run");
    assert_eq!(parsed.exports[0].value.index, 1);
    assert_eq!(parsed.exports[0].value.kind, ExternalKind::Func);
    assert_eq!(parsed.tables[0].value.ty.initial, 1);
    assert_eq!(parsed.memories[0].value.maximum, Some(2));
    assert_eq!(
        parsed.globals[0].value.initializer.bytes(&wasm),
        Some(&b"\x41\x07\x0b"[..])
    );
    assert_eq!(parsed.start.unwrap().value, 1);
    assert_eq!(parsed.declared_data_count.unwrap().value, 2);

    let segment = &parsed.elements[0].value;
    let ElementMode::Active {
        table_index,
        offset_expr,
    } = &segment.mode
    else {
        panic!("active segment")
    };
    assert_eq!(*table_index, 0);
    assert_eq!(offset_expr.bytes(&wasm), Some(&b"\x41\0\x0b"[..]));
    let ElementValues::Functions(items) = &segment.items else {
        panic!("function indices")
    };
    assert_eq!(items[0].value, 1);
    assert_eq!(items[0].source.bytes(&wasm), Some(&b"\x01"[..]));
    let segment = &parsed.elements[1].value;
    assert_eq!(segment.mode, ElementMode::Passive);
    let ElementValues::Expressions { ty, expressions } = &segment.items else {
        panic!("expression items")
    };
    assert_eq!(*ty, RefType::FUNCREF);
    assert_eq!(expressions[0].bytes(&wasm), Some(&b"\xd0\x70\x0b"[..]));
    assert_eq!(
        parsed.data[0].value.bytes,
        span(data.start + 6..data.start + 9)
    );
    assert_eq!(parsed.data[0].value.bytes.bytes(&wasm), Some(&b"ABC"[..]));
    assert_eq!(parsed.data[1].value.mode, DataMode::Passive);
    assert_eq!(parsed.data[1].value.bytes.bytes(&wasm), Some(&b"XY"[..]));

    let actual: Vec<_> = parsed.names.iter().map(|entry| entry.value).collect();
    assert_eq!(
        actual,
        [
            NameEntry {
                kind: NameKind::Module,
                owner_index: None,
                index: None,
                name: "fixture"
            },
            NameEntry {
                kind: NameKind::Function,
                owner_index: None,
                index: Some(1),
                name: "run"
            },
            NameEntry {
                kind: NameKind::Local,
                owner_index: Some(1),
                index: Some(0),
                name: "x"
            },
        ]
    );
    assert_eq!(
        parsed.producers[0].value,
        Producer {
            field: "language",
            name: "Rust",
            version: "1.0"
        }
    );
    assert_eq!(parsed.sections.last().unwrap().custom_name, Some("note"));
}

#[test]
fn validates_operator_types_and_simd() {
    let mut simd = vec![0xfd, 0x0c]; // v128.const
    simd.extend([0; 16]);
    simd.extend([0x1a, 0x0b]);
    let wasm = core_function(&simd);
    assert!(read(&wasm, &Limits::default(), Cancellation::NEVER).is_ok());
    let wasm = core_function(&[0x1a, 0x0b]); // drop with an empty stack
    let at = wasm.len() - 2;
    assert!(
        matches!(read(&wasm, &Limits::default(), Cancellation::NEVER), Err(WasmError::Malformed { at: offset, .. }) if offset == at)
    );
    let wasm = core_function(&[0x01]); // no final end
    assert!(matches!(
        read(&wasm, &Limits::default(), Cancellation::NEVER),
        Err(WasmError::Malformed { .. })
    ));

    let component = b"\0asm\x0d\x00\x01\x00";
    assert!(matches!(
        read(component, &Limits::default(), Cancellation::NEVER),
        Err(WasmError::UnsupportedEncoding { at: 0 })
    ));
}

#[test]
fn checks_byte_function_operand_and_control_limits() {
    let full = Limits::default();
    let mut count = Vec::new();
    leb(1_000_001, &mut count);
    let mut declared = HEADER.to_vec();
    let span = section(&mut declared, 3, &count);
    assert_eq!(
        read(&declared, &full, Cancellation::NEVER).unwrap_err(),
        WasmError::Limit {
            at: span.start,
            kind: Limit::Functions
        }
    );
    let mut orphan_code = HEADER.to_vec();
    let span = section(&mut orphan_code, 10, &count);
    assert!(matches!(
        read(&orphan_code, &full, Cancellation::NEVER),
        Err(WasmError::Malformed { at, .. }) if at == span.start
    ));
    let (wasm, code, _) = fixture();
    let body_limit = Limits {
        body_bytes: 6,
        ..full
    };
    assert_eq!(
        read(&wasm, &body_limit, Cancellation::NEVER).unwrap_err(),
        WasmError::Limit {
            at: code.start + 2,
            kind: Limit::BodyBytes
        }
    );
    let imported_plus_defined = Limits {
        functions: 1,
        ..full
    };
    assert!(matches!(
        read(&wasm, &imported_plus_defined, Cancellation::NEVER),
        Err(WasmError::Limit {
            kind: Limit::Functions,
            ..
        })
    ));
    let metadata = Limits {
        metadata_records: 2,
        ..full
    };
    assert!(matches!(
        read(&wasm, &metadata, Cancellation::NEVER),
        Err(WasmError::Limit {
            kind: Limit::MetadataRecords,
            ..
        })
    ));
    let bytes = Limits {
        module_bytes: wasm.len() - 1,
        ..full
    };
    assert_eq!(
        read(&wasm, &bytes, Cancellation::NEVER).unwrap_err(),
        WasmError::Limit {
            at: 0,
            kind: Limit::ModuleBytes
        }
    );

    let mut nesting = [0x02, 0x40].repeat(1024);
    nesting.extend([0x0b; 1025]);
    let wasm = core_function(&nesting);
    assert!(read(&wasm, &full, Cancellation::NEVER).is_ok());
    let nesting = [&[0x02, 0x40][..], nesting.as_slice(), &[0x0b][..]].concat();
    let wasm = core_function(&nesting);
    assert!(matches!(
        read(&wasm, &full, Cancellation::NEVER),
        Err(WasmError::Limit {
            kind: Limit::ControlDepth,
            ..
        })
    ));
    let mut operands = [0x41, 0].repeat(4097);
    operands.extend([0x1a; 4097]);
    operands.push(0x0b);
    let wasm = core_function(&operands);
    assert!(matches!(
        read(&wasm, &full, Cancellation::NEVER),
        Err(WasmError::Limit {
            kind: Limit::OperandStack,
            ..
        })
    ));
}

#[test]
fn truncation_is_rejected_except_at_complete_module_boundaries() {
    let mut wasm = HEADER.to_vec();
    section(&mut wasm, 0, b"\x04note\x01\x02\x03");
    for end in 0..wasm.len() {
        let result = read(&wasm[..end], &Limits::default(), Cancellation::NEVER);
        assert_eq!(result.is_ok(), end == HEADER.len(), "prefix {end}");
    }
    assert!(read(&wasm, &Limits::default(), Cancellation::NEVER).is_ok());
    let (wasm, code, _) = fixture();
    for end in code.clone() {
        assert!(
            read(&wasm[..end], &Limits::default(), Cancellation::NEVER).is_err(),
            "code prefix {end}"
        );
    }
}

#[test]
fn validation_can_be_cancelled_while_reading_operators() {
    let mut operators = vec![0x01; 1000];
    operators.push(0x0b);
    let wasm = core_function(&operators);
    let checks = Cell::new(0);
    let should_cancel = || {
        checks.set(checks.get() + 1);
        checks.get() >= 6
    };
    assert_eq!(
        read(&wasm, &Limits::default(), Cancellation::new(&should_cancel)).unwrap_err(),
        WasmError::Cancelled
    );
}

#[test]
fn mutations_keep_all_successful_ranges_file_backed() {
    let (wasm, _, _) = fixture();
    for variant in crate::test_mutations::byte_mutations(&wasm, 2048, 0x313a_d2b1_aab4_c502) {
        if let Ok(module) = read(&variant, &Limits::default(), Cancellation::NEVER) {
            assert!(module.header.bytes(&variant).is_some());
            for section in module.sections {
                assert!(section.source.bytes(&variant).is_some());
                assert!(section.payload.bytes(&variant).is_some());
            }
            for function in module.functions {
                assert!(function.body.bytes(&variant).is_some());
                assert!(function.operators.bytes(&variant).is_some());
            }
            for segment in module.data {
                assert!(segment.value.bytes.bytes(&variant).is_some());
            }
        }
    }
}
