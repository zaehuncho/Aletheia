#![cfg(all(target_os = "windows", target_env = "msvc"))]

#[path = "../../test-support/corpus.rs"]
mod corpus;
#[path = "../../test-support/msvc.rs"]
mod msvc;

use aletheia_core::analysis::AnalysisSnapshot;
use aletheia_core::cancellation::Cancellation;
use aletheia_core::cli::report::{Request, analyze_path};
use aletheia_core::debug_types::{
    CatalogBudget, CatalogDiagnostic, CatalogStage, Error, read_catalog,
};
use aletheia_core::decompile::ast::VarAnchor;
use aletheia_core::ir::Width;
use aletheia_core::pe::metadata::ExportKind;
use std::{
    fs,
    path::{Path, PathBuf},
};

const CANCEL: Cancellation<'static> = Cancellation::NEVER;

#[test]
#[ignore = "requires the x64 MSVC compiler and linker with PDB output"]
fn whole_pdb_layouts_match_all_six_procedure_scoped_fixtures() {
    let Some(compiler) = corpus::require_found("x64 MSVC cl.exe", msvc::msvc_x64_cl()) else {
        return;
    };
    let scratch = msvc::new_scratch();
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    for optimization in ["/Od", "/O2"] {
        let output = scratch.path().join(&optimization[1..]);
        fs::create_dir(&output).unwrap();
        for name in [
            "ir_pdb_arrays.c",
            "ir_pdb_bitfields.c",
            "ir_pdb_inheritance.cpp",
            "ir_pdb_enums.cpp",
            "ir_pdb_embedded.cpp",
            "ir_pdb_nested_arrays.cpp",
        ] {
            let Some(dll) = corpus::require_found(
                "x64 MSVC link.exe",
                msvc::build_fixture(
                    &compiler,
                    &fixtures.join(name),
                    &output,
                    optimization,
                    true,
                    &[],
                    &[],
                ),
            ) else {
                return;
            };
            let pe = fs::read(&dll).unwrap();
            let pdb = fs::read(dll.with_extension("pdb")).unwrap();
            let snapshot = AnalysisSnapshot::from_bytes(pe.clone());
            let catalog =
                read_catalog(&pe, &snapshot.pe, &pdb, CatalogBudget::default(), CANCEL).unwrap();
            assert_eq!(
                catalog.identity,
                snapshot.codeview_identity().unwrap().unwrap()
            );
            let exports = snapshot.pe_metadata(CANCEL).unwrap().exports.unwrap();
            let mut comparisons = 0;
            for export in exports
                .entries
                .iter()
                .filter(|export| export.kind == ExportKind::Code)
            {
                let selected = snapshot
                    .debug_types(u64::from(export.target_rva), &pdb)
                    .unwrap();
                assert!(
                    catalog
                        .procedures
                        .iter()
                        .any(|procedure| procedure.type_index == selected.procedure.type_index),
                    "{optimization} {name} missing signature for {}",
                    selected.procedure.name
                );
                for argument in &selected.arguments {
                    let from_catalog = catalog
                        .records
                        .iter()
                        .find(|record| record.type_index == argument.layout.type_index);
                    assert_eq!(
                        from_catalog,
                        Some(&argument.layout),
                        "{optimization} {name} {}",
                        selected.procedure.name
                    );
                    comparisons += 1;
                }
                for enumeration in &selected.enumerations {
                    assert_eq!(
                        catalog
                            .enumerations
                            .iter()
                            .find(|record| record.type_index == enumeration.type_index),
                        Some(enumeration)
                    );
                }
            }
            assert!(
                comparisons > 0,
                "{optimization} {name}: no layout comparisons"
            );
            eprintln!("{optimization} {name}: {comparisons} equal layouts");
        }
    }
}

#[test]
#[ignore = "requires the x64 MSVC compiler, linker, and Windows SDK"]
fn polymorphic_pdb_layouts_keep_vtable_slots_nested_types_and_base_offsets() {
    let Some(compiler) = corpus::require_found("x64 MSVC cl.exe", msvc::msvc_x64_cl()) else {
        return;
    };
    let libraries = rtti_libraries(&compiler);
    let scratch = msvc::new_scratch();
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ir_types_cxx.cpp");
    for optimization in ["/Od", "/O2"] {
        let output = scratch.path().join(&optimization[1..]);
        fs::create_dir(&output).unwrap();
        let Some(dll) = corpus::require_found(
            "x64 MSVC link.exe",
            msvc::build_fixture(
                &compiler,
                &source,
                &output,
                optimization,
                true,
                &libraries,
                &["/GR"],
            ),
        ) else {
            return;
        };
        let pe = fs::read(&dll).unwrap();
        let pdb = fs::read(dll.with_extension("pdb")).unwrap();
        let snapshot = AnalysisSnapshot::from_bytes(pe.clone());
        let catalog =
            read_catalog(&pe, &snapshot.pe, &pdb, CatalogBudget::default(), CANCEL).unwrap();
        let metadata = snapshot.pe_metadata(CANCEL).unwrap();
        let exports = metadata.exports.unwrap();
        let report = |name: &str| {
            let rva = exports
                .entries
                .iter()
                .find(|entry| entry.names.iter().any(|symbol| symbol.text == name))
                .unwrap()
                .target_rva;
            snapshot.debug_types(u64::from(rva), &pdb).unwrap()
        };
        let update = report("call_update");
        assert!(update.constructor.is_none());
        let base = &update.arguments[0].layout;
        assert_eq!(
            (base.name.as_str(), base.byte_size, base.complete),
            ("counter_base", 16, true)
        );
        assert_eq!(
            base.fields
                .iter()
                .map(|f| (f.name.as_str(), f.offset))
                .collect::<Vec<_>>(),
            [("count", 8)]
        );
        let [vtable] = base.vtable_pointers.as_slice() else {
            panic!("expected one declared base vtable pointer: {base:?}");
        };
        assert_eq!((vtable.declared_slots, vtable.object_offset), (2, None));
        let [nested] = base.nested_types.as_slice() else {
            panic!("expected the nested adjustment type: {base:?}");
        };
        assert_eq!(nested.name, "adjustment");
        let read = report("call_read");
        let adjustment = &read.arguments[1].layout;
        assert_eq!(adjustment.name, "counter_base::adjustment");
        assert!(
            nested.type_index == adjustment.type_index
                || catalog.type_aliases.iter().any(|alias| {
                    (alias.type_index, alias.definition_type_index)
                        == (nested.type_index, adjustment.type_index)
                })
        );
        assert_eq!(
            base.introduced_virtual_methods
                .iter()
                .map(|m| (m.name.as_str(), m.slot_offset))
                .collect::<Vec<_>>(),
            [("update", 0), ("read", 8)]
        );
        assert!(catalog.records.iter().any(|layout| layout == base));

        let inherited = report("call_mask");
        let derived = &inherited.arguments[0].layout;
        assert_eq!(
            (derived.name.as_str(), derived.byte_size, derived.complete),
            ("combined_counter", 40, true)
        );
        assert_eq!(
            derived
                .base_classes
                .iter()
                .map(|b| (b.name.as_str(), b.offset))
                .collect::<Vec<_>>(),
            [("counter_base", 0), ("mask_base", 16)]
        );
        assert_eq!(
            derived
                .introduced_virtual_methods
                .iter()
                .map(|m| (m.name.as_str(), m.slot_offset))
                .collect::<Vec<_>>(),
            [("current", 16)]
        );
        let virtual_inheritance = report("read_virtual_counter");
        let incomplete = &virtual_inheritance.arguments[0].layout;
        assert!(!incomplete.complete);
        assert_eq!(
            incomplete
                .fields
                .iter()
                .map(|f| (f.name.as_str(), f.offset))
                .collect::<Vec<_>>(),
            [("extra", 8)]
        );

        for class in [
            "counter_base",
            "mask_base",
            "combined_counter",
            "virtual_counter",
        ] {
            let prefix = format!("??0{class}@@");
            let entry = exports
                .entries
                .iter()
                .find(|entry| {
                    entry
                        .names
                        .iter()
                        .any(|name| name.text.starts_with(&prefix))
                })
                .unwrap();
            let request = Request {
                address: u64::from(entry.target_rva),
                ast: true,
                ir: true,
                ..Request::default()
            };
            let matched = analyze_path(
                &dll,
                &Request {
                    pdb: Some(dll.with_extension("pdb")),
                    ..request.clone()
                },
            );
            assert!(matched.errors.is_empty(), "{class}: {:?}", matched.errors);
            let debug = matched.debug_types.unwrap();
            let virtual_bases = class == "virtual_counter";
            assert_eq!(debug.procedure.name, format!("{class}::{class}"));
            assert_eq!(debug.constructor.unwrap().virtual_bases, virtual_bases);
            let receiver = &debug.arguments[0];
            assert_eq!((receiver.position, receiver.abi_position), (0, Some(1)));
            assert_eq!(receiver.layout.name, class);
            assert_eq!(receiver.layout.complete, !virtual_bases);
            let decompiled = matched.decompiled.unwrap();
            let expected_offsets: &[u32] = match (optimization, class) {
                (_, "counter_base" | "mask_base") => &[0],
                ("/O2", "combined_counter") => &[0, 16],
                _ => &[],
            };
            let writes = &decompiled.vtable_writes;
            assert_eq!(
                writes
                    .iter()
                    .map(|write| write.object_offset)
                    .collect::<Vec<_>>(),
                expected_offsets,
                "{optimization} {class}",
            );
            let instructions = &matched.ir.unwrap().instructions;
            for write in writes {
                assert_eq!(write.class_name, class);
                let table = metadata
                    .msvc_rtti
                    .iter()
                    .find(|table| table.rva == write.table_rva)
                    .unwrap();
                assert_eq!(table.object_offset, write.object_offset);
                assert_eq!(table.locator.rva, Some(write.locator_rva));
                let store = instructions
                    .iter()
                    .find(|inst| inst.source == write.store)
                    .unwrap();
                assert!(matches!(
                    store.operation,
                    aletheia_core::ir::Operation::Move {
                        destination: aletheia_core::ir::Location::Memory {
                            width: Width::W64,
                            ..
                        },
                        ..
                    }
                ));
                assert!(
                    decompiled
                        .source_locations
                        .iter()
                        .any(|loc| loc.address == write.store.va)
                );
            }
            let ast = decompiled.ast.unwrap();
            let this = &ast.variables[ast.signature.parameters[0].0 as usize];
            assert_eq!(this.name, "this", "{optimization} {class}");
            assert_eq!(this.anchor, Some(VarAnchor::Argument { position: 1 }));
            assert_eq!(this.width, Some(Width::W64));
            assert_eq!(
                this.ty.as_ref().unwrap().display,
                Some(format!("struct {class} *"))
            );

            let generic = analyze_path(&dll, &request);
            assert!(generic.errors.is_empty(), "{class}: {:?}", generic.errors);
            assert!(generic.debug_types.is_none());
            let generic = generic.decompiled.unwrap();
            assert!(generic.vtable_writes.is_empty());
            assert!(
                generic
                    .ast
                    .unwrap()
                    .variables
                    .iter()
                    .all(|variable| variable.name != "this")
            );
        }

        for (name, method, owner, receiver, offset, slot) in [
            (
                "call_update",
                "update",
                "counter_base",
                "counter_base",
                0,
                0,
            ),
            ("call_read", "read", "counter_base", "counter_base", 0, 1),
            ("call_mask", "apply", "mask_base", "combined_counter", 16, 0),
            (
                "call_mask_ref",
                "apply",
                "mask_base",
                "combined_counter",
                16,
                0,
            ),
        ] {
            let address = exports
                .entries
                .iter()
                .find(|entry| entry.names.iter().any(|symbol| symbol.text == name))
                .unwrap()
                .target_rva;
            let request = Request {
                address: u64::from(address),
                ast: true,
                ir: true,
                ..Request::default()
            };
            let matched = analyze_path(
                &dll,
                &Request {
                    pdb: Some(dll.with_extension("pdb")),
                    ..request.clone()
                },
            );
            assert!(matched.errors.is_empty(), "{name}: {:?}", matched.errors);
            let decompiled = matched.decompiled.unwrap();
            let [call] = decompiled.virtual_calls.as_slice() else {
                panic!("{optimization} {name}: {}", decompiled.source);
            };
            assert_eq!(call.receiver_argument, 1);
            assert_eq!((call.object_offset, call.slot_index), (offset, slot));
            assert_eq!(
                (
                    call.declaring_type.as_str(),
                    call.receiver_type.as_str(),
                    call.method.as_str()
                ),
                (owner, receiver, method)
            );
            let expected_call = match name {
                "call_update" => "eax = reinterpret_cast<counter_base *>(rcx)->update(edx);",
                "call_read" => "eax = reinterpret_cast<const counter_base *>(rcx)->read(rdx);",
                _ => "eax = reinterpret_cast<const mask_base *>(rcx)->apply(edx);",
            };
            assert_eq!(call.member_call.as_deref(), Some(expected_call));
            let table = metadata
                .msvc_rtti
                .iter()
                .find(|table| table.rva == call.declared_table_rva)
                .unwrap();
            assert_eq!(table.object_offset, offset);
            assert_eq!(
                table.slots[slot as usize].target.rva,
                Some(call.declared_target_rva)
            );
            let instructions = matched.ir.unwrap().instructions;
            assert!(instructions.iter().any(|inst| inst.source == call.call
                && matches!(
                    inst.operation,
                    aletheia_core::ir::Operation::Call {
                        target: aletheia_core::ir::Target::Indirect { .. },
                        ..
                    }
                )));
            let lines: Vec<_> = decompiled.source.lines().collect();
            let mut label = format!("{owner}::{method}, virtual slot {slot}");
            if name == "call_mask" {
                let selection = call.nullable_base_cast.unwrap();
                label.push_str(", null-preserving base cast");
                let operation = &instructions
                    .iter()
                    .find(|inst| inst.source == selection)
                    .unwrap()
                    .operation;
                use aletheia_core::ir::{Condition, Operation};
                match optimization {
                    "/Od" => assert!(matches!(
                        operation,
                        Operation::Branch {
                            condition: Condition::Equal,
                            ..
                        }
                    )),
                    _ => assert!(matches!(
                        operation,
                        Operation::ConditionalMove {
                            condition: Condition::Equal,
                            ..
                        }
                    )),
                }
                assert!(selection.va < call.vptr_load.va);
                assert!(decompiled.resolved_virtual_calls.is_empty());
                let rva = selection.rva.unwrap();
                let section = snapshot
                    .pe
                    .sections
                    .iter()
                    .find(|section| rva >= section.vaddr && rva - section.vaddr < section.raw_size)
                    .unwrap();
                let start = (section.raw_ptr + rva - section.vaddr) as usize;
                let mut reversed = pe.clone();
                let opcode = match &reversed[start..start + selection.byte_len as usize] {
                    [0x74, _] => start,
                    [0x0f, 0x84, ..] => start + 1,
                    [0x48..=0x4f, 0x0f, 0x44, _] => start + 2,
                    bytes => panic!("unexpected selector encoding {bytes:x?}"),
                };
                reversed[opcode] ^= 1;
                let reversed_path = output.join("reversed_null_cast.dll");
                fs::write(&reversed_path, reversed).unwrap();
                let reversed = analyze_path(
                    &reversed_path,
                    &Request {
                        pdb: Some(dll.with_extension("pdb")),
                        ..request.clone()
                    },
                );
                assert!(reversed.errors.is_empty() && reversed.debug_types.is_some());
                let code = reversed.decompiled.unwrap();
                assert!(code.virtual_calls.is_empty(), "{}", code.source);
                assert!(code.resolved_virtual_calls.is_empty());
            } else {
                assert!(call.nullable_base_cast.is_none());
            }
            assert!(
                decompiled.source_locations.iter().any(|location| {
                    location.address == call.call.va
                        && lines[location.line - 1].contains(&label)
                        && lines[location.line - 1].contains(expected_call)
                        && lines[location.line - 1].contains("// unresolved_call(")
                }),
                "{}",
                decompiled.source
            );
            let generic = analyze_path(&dll, &request).decompiled.unwrap();
            assert!(generic.virtual_calls.is_empty());
            assert!(!generic.source.contains(&label));
        }

        assert!(metadata.msvc_rtti.iter().any(|table| {
            table.object_offset == 0
                && table
                    .bases
                    .first()
                    .is_some_and(|base| base.ty.raw == ".?AUcounter_base@@")
                && table.slots.len() >= usize::from(vtable.declared_slots)
        }));
        eprintln!(
            "{optimization}: 2 declared counter_base slots, a nested type, two direct bases, and four typed constructor receivers"
        );
    }
}

#[test]
#[ignore = "requires the x64 MSVC compiler, linker, and Windows SDK"]
fn virtual_call_renders_mixed_registers_and_keeps_aggregate_transport_opaque() {
    let Some(compiler) = corpus::require_found("x64 MSVC cl.exe", msvc::msvc_x64_cl()) else {
        return;
    };
    let libraries = rtti_libraries(&compiler);
    let scratch = msvc::new_scratch();
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ir_virtual_abi.cpp");
    for optimization in ["/Od", "/O2"] {
        let output = scratch.path().join(&optimization[1..]);
        fs::create_dir(&output).unwrap();
        let Some(dll) = corpus::require_found(
            "x64 MSVC link.exe",
            msvc::build_fixture(
                &compiler,
                &source,
                &output,
                optimization,
                true,
                &libraries,
                &["/GR"],
            ),
        ) else {
            return;
        };
        let snapshot = AnalysisSnapshot::from_bytes(fs::read(&dll).unwrap());
        let exports = snapshot.pe_metadata(CANCEL).unwrap().exports.unwrap();
        for (export, method, expected) in [
            (
                "call_mix",
                "mix",
                Some(
                    "xmm0.f64 = reinterpret_cast<const abi_counter *>(rcx)->mix(xmm1.f64, r8w, xmm3.f32);",
                ),
            ),
            ("call_packet", "packet_value", None),
            ("call_small", "small_value", None),
        ] {
            let rva = exports
                .entries
                .iter()
                .find(|entry| entry.names.iter().any(|n| n.text == export))
                .unwrap()
                .target_rva;
            let report = analyze_path(
                &dll,
                &Request {
                    address: u64::from(rva),
                    pdb: Some(dll.with_extension("pdb")),
                    ast: true,
                    ir: true,
                    ..Request::default()
                },
            );
            assert!(
                report.errors.is_empty(),
                "{optimization} {export}: {:?}",
                report.errors
            );
            let function = report.decompiled.unwrap();
            if export == "call_packet" && optimization == "/Od" {
                // REP MOVSB in this build can invalidate the saved receiver.
                // It is fine to decline the entire declaration in that case.
                assert!(
                    function
                        .virtual_calls
                        .iter()
                        .all(|call| call.member_call.is_none())
                );
                assert!(function.source.contains("unresolved_call("));
                continue;
            }
            let [call] = function.virtual_calls.as_slice() else {
                panic!("{optimization} {export}: {}", function.source);
            };
            assert_eq!(call.method, method);
            assert_eq!(
                call.member_call.as_deref(),
                expected,
                "{optimization}: {}",
                function.source
            );
            if let Some(expected) = expected {
                assert!(function.source.contains(expected));
            } else {
                assert!(function.source.contains("unresolved_call("));
            }
        }
    }
}

fn rtti_libraries(compiler: &Path) -> [PathBuf; 3] {
    let vc = compiler.ancestors().nth(4).unwrap();
    let sdk = std::path::PathBuf::from(std::env::var_os("ProgramFiles(x86)").unwrap())
        .join("Windows Kits/10/Lib");
    let ucrt = fs::read_dir(sdk)
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.path().join("ucrt/x64/ucrt.lib"))
        .filter(|path| path.is_file())
        .max()
        .expect("Windows SDK x64 ucrt.lib");
    [
        vc.join("lib/x64/vcruntime.lib"),
        vc.join("lib/x64/msvcrt.lib"),
        ucrt,
    ]
}

#[test]
#[ignore = "requires the x64 MSVC compiler, linker, and Windows SDK"]
fn matching_pdb_labels_instance_destructors_and_corroborates_their_vtable_writes() {
    let Some(compiler) = corpus::require_found("x64 MSVC cl.exe", msvc::msvc_x64_cl()) else {
        return;
    };
    let libraries = rtti_libraries(&compiler);
    let scratch = msvc::new_scratch();
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ir_dtor_probe.cpp");
    for optimization in ["/Od", "/O2"] {
        let output = scratch.path().join(&optimization[1..]);
        fs::create_dir(&output).unwrap();
        let Some(dll) = corpus::require_found(
            "x64 MSVC link.exe",
            msvc::build_fixture(
                &compiler,
                &source,
                &output,
                optimization,
                true,
                &libraries,
                &["/GR"],
            ),
        ) else {
            return;
        };
        let snapshot = AnalysisSnapshot::from_bytes(fs::read(&dll).unwrap());
        let metadata = snapshot.pe_metadata(CANCEL).unwrap();
        let exports = metadata.exports.unwrap();
        for (name, writes) in [
            ("scope_counter", 0),
            ("base_counter", 1),
            ("derived_counter", 1),
        ] {
            let prefix = format!("??1{name}@@");
            let entry = exports
                .entries
                .iter()
                .find(|entry| {
                    entry
                        .names
                        .iter()
                        .any(|symbol| symbol.text.starts_with(&prefix))
                })
                .unwrap();
            let request = Request {
                address: u64::from(entry.target_rva),
                pdb: Some(dll.with_extension("pdb")),
                ast: true,
                ..Request::default()
            };
            let report = analyze_path(&dll, &request);
            assert!(report.errors.is_empty(), "{name}: {:?}", report.errors);
            let types = report.debug_types.unwrap();
            assert_eq!(types.procedure.name, format!("{name}::~{name}"));
            assert!(types.destructor);
            assert!(types.constructor.is_none());
            let decompiled = report.decompiled.unwrap();
            let header = decompiled.source.lines().next().unwrap();
            assert!(
                header.contains(&format!("struct {name} *this")),
                "{optimization} {name}: {header}"
            );
            assert!(header.contains(&format!("/* {name}::~{name} */")));
            let ast = decompiled.ast.unwrap();
            let this = &ast.variables[ast.signature.parameters[0].0 as usize];
            assert_eq!(this.anchor, Some(VarAnchor::Argument { position: 1 }));
            assert_eq!(
                decompiled.vtable_writes.len(),
                writes,
                "{optimization} {name}"
            );
            for write in decompiled.vtable_writes {
                let table = metadata
                    .msvc_rtti
                    .iter()
                    .find(|table| table.rva == write.table_rva)
                    .unwrap();
                assert_eq!(write.class_name, name);
                assert_eq!((write.object_offset, table.object_offset), (0, 0));
                assert_eq!(table.locator.rva, Some(write.locator_rva));
                assert!(
                    decompiled
                        .source_locations
                        .iter()
                        .any(|location| location.address == write.store.va)
                );
            }
            let no_symbols = analyze_path(
                &dll,
                &Request {
                    pdb: None,
                    ..request.clone()
                },
            );
            assert!(no_symbols.debug_types.is_none());
            assert!(no_symbols.decompiled.unwrap().vtable_writes.is_empty());
            let truncated = analyze_path(
                &dll,
                &Request {
                    count: 2,
                    ..request
                },
            );
            let truncated = truncated.decompiled.unwrap();
            assert!(truncated.vtable_writes.is_empty());
            assert!(!truncated.source.contains(&format!("/* {name}::~{name} */")));
        }
    }
}

#[test]
#[ignore = "requires the x64 MSVC compiler, assembler, linker, and Windows SDK"]
fn installed_vtable_dispatch_resolves_without_a_pdb() {
    use std::process::Command;

    let Some(compiler) = corpus::require_found("x64 MSVC cl.exe", msvc::msvc_x64_cl()) else {
        return;
    };
    let assembler = compiler.with_file_name("ml64.exe");
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let scratch = msvc::new_scratch();
    for optimization in ["/Od", "/O2"] {
        let output = scratch.path().join(&optimization[1..]);
        fs::create_dir(&output).unwrap();
        let object = output.join("vtable_sites.obj");
        let run = Command::new(&assembler)
            .current_dir(&output)
            .args(["/nologo", "/c", "/Fovtable_sites.obj"])
            .arg(fixtures.join("ir_vtable_install.asm"))
            .output()
            .expect("MSVC x64 assembler starts");
        assert!(run.status.success(), "{run:?}");
        let mut libraries = rtti_libraries(&compiler).to_vec();
        libraries.push(object);
        let dll = msvc::build_fixture(
            &compiler,
            &fixtures.join("ir_vtable_install.cpp"),
            &output,
            optimization,
            false,
            &libraries,
            &["/GR"],
        )
        .expect("linked fixture");
        let snapshot = AnalysisSnapshot::from_bytes(fs::read(&dll).unwrap());
        let metadata = snapshot.pe_metadata(CANCEL).unwrap();
        let exports = metadata.exports.unwrap();
        let export = |name: &str| {
            exports
                .entries
                .iter()
                .find(|entry| entry.names.iter().any(|item| item.text == name))
                .unwrap()
                .target_rva
        };
        let view = |name: &str| {
            analyze_path(
                &dll,
                &Request {
                    address: u64::from(export(name)),
                    ast: true,
                    ir: true,
                    ..Request::default()
                },
            )
        };
        for (name, slot, offset, type_name) in [
            ("installed_update", 0, 0, ".?AUcounter_base@@"),
            ("installed_register_read", 1, 0, ".?AUcounter_base@@"),
            ("installed_secondary_apply", 0, 16, ".?AUcombined_counter@@"),
        ] {
            let report = view(name);
            assert!(
                report.errors.is_empty(),
                "{optimization} {name}: {:?}",
                report.errors
            );
            assert!(report.debug_types.is_none());
            let decompiled = report.decompiled.unwrap();
            assert!(decompiled.virtual_calls.is_empty());
            let [call] = decompiled.resolved_virtual_calls.as_slice() else {
                panic!("{optimization} {name}: {}", decompiled.source);
            };
            assert_eq!(
                (call.receiver_argument, call.slot_index, call.object_offset),
                (1, slot, offset)
            );
            let table = metadata
                .msvc_rtti
                .iter()
                .find(|table| table.rva == call.table_rva)
                .unwrap();
            assert_eq!(table.bases[0].ty.raw, type_name);
            assert_eq!(table.object_offset, offset);
            assert_eq!(table.slots[slot as usize].target.rva, Some(call.target_rva));
            assert_eq!(
                call.slot_load == call.call,
                name != "installed_register_read"
            );
            assert!(call.vptr_store.va < call.vptr_load.va);
            let operation = &report
                .ir
                .unwrap()
                .instructions
                .into_iter()
                .find(|instruction| instruction.source == call.call)
                .unwrap()
                .operation;
            assert!(matches!(
                operation,
                aletheia_core::ir::Operation::Call {
                    target: aletheia_core::ir::Target::Indirect { .. },
                    ..
                }
            ));
            let lines: Vec<_> = decompiled.source.lines().collect();
            assert!(decompiled.source_locations.iter().any(|location| {
                location.address == call.call.va
                    && lines[location.line - 1].contains(&format!(
                        "vtable slot {slot} resolves to RVA {:#x}",
                        call.target_rva
                    ))
            }));
        }
        for name in [
            "call_update",
            "maybe_installed_update",
            "clobbered_vptr_update",
            "old_vptr_update",
        ] {
            let report = view(name);
            assert!(
                report.errors.is_empty(),
                "{optimization} {name}: {:?}",
                report.errors
            );
            assert!(
                report.decompiled.unwrap().resolved_virtual_calls.is_empty(),
                "{optimization} {name}"
            );
        }
        eprintln!(
            "{optimization}: three installed vtables resolved, four controls remained indirect"
        );
    }
}

#[test]
#[ignore = "requires the x64 MSVC compiler and linker with PDB output"]
fn catalog_retains_static_data_scalar_parameters_and_member_receivers() {
    let Some(compiler) = corpus::require_found("x64 MSVC cl.exe", msvc::msvc_x64_cl()) else {
        return;
    };
    let scratch = msvc::new_scratch();
    let source = scratch.path().join("catalog_data.c");
    fs::write(
        &source,
        r#"
        __declspec(dllexport) volatile unsigned catalog_initialized = 11;
        __declspec(dllexport) volatile unsigned catalog_zero;
        static volatile unsigned catalog_static = 22;
        int _fltused = 0;
        __declspec(dllexport) __declspec(noinline)
        unsigned catalog_args(unsigned first, double second, ...) {
            return first + (unsigned)second + catalog_initialized + catalog_zero + catalog_static;
        }
    "#,
    )
    .unwrap();
    let Some(dll) = corpus::require_found(
        "x64 MSVC link.exe",
        msvc::build_fixture(&compiler, &source, scratch.path(), "/O2", true, &[], &[]),
    ) else {
        return;
    };
    let pe = fs::read(&dll).unwrap();
    let pdb = fs::read(dll.with_extension("pdb")).unwrap();
    let snapshot = AnalysisSnapshot::from_bytes(pe.clone());
    let budget = CatalogBudget::default();
    let catalog = read_catalog(&pe, &snapshot.pe, &pdb, budget, CANCEL).unwrap();
    let exports = snapshot.pe_metadata(CANCEL).unwrap().exports.unwrap();
    let rva = |name: &str| {
        exports
            .entries
            .iter()
            .find(|entry| entry.names.iter().any(|symbol| symbol.text == name))
            .unwrap()
            .target_rva
    };
    for name in ["catalog_initialized", "catalog_zero"] {
        assert!(
            catalog
                .globals
                .iter()
                .any(|data| data.name == name && data.global && data.rva == rva(name)),
            "{name}: {:?}",
            catalog.globals
        );
    }
    assert!(
        catalog
            .globals
            .iter()
            .any(|data| data.name == "catalog_static" && !data.global),
        "{:?}",
        catalog.globals
    );
    let type_index = snapshot
        .debug_types(u64::from(rva("catalog_args")), &pdb)
        .unwrap()
        .procedure
        .type_index;
    let signature = catalog
        .procedures
        .iter()
        .find(|entry| entry.type_index == type_index)
        .unwrap();
    assert!(signature.variadic);
    assert_eq!(signature.parameter_type_indices, [0x75, 0x41]); // unsigned int, double
    let limited = read_catalog(
        &pe,
        &snapshot.pe,
        &pdb,
        CatalogBudget {
            symbol_records: 0,
            ..budget
        },
        CANCEL,
    )
    .unwrap();
    assert!(limited.partial && limited.globals.is_empty());
    assert_eq!(limited.procedures, catalog.procedures);
    assert!(
        limited
            .diagnostics
            .contains(&CatalogDiagnostic::BudgetReached {
                stage: CatalogStage::SymbolRecords,
                limit: 0
            })
    );

    let members = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/abi_signatures.cpp");
    let Some(member_dll) = corpus::require_found(
        "x64 MSVC link.exe",
        msvc::build_fixture(&compiler, &members, scratch.path(), "/O2", true, &[], &[]),
    ) else {
        return;
    };
    let member_pe = fs::read(&member_dll).unwrap();
    let member_pdb = fs::read(member_dll.with_extension("pdb")).unwrap();
    let member_snapshot = AnalysisSnapshot::from_bytes(member_pe.clone());
    let members =
        read_catalog(&member_pe, &member_snapshot.pe, &member_pdb, budget, CANCEL).unwrap();
    let member_exports = member_snapshot
        .pe_metadata(CANCEL)
        .unwrap()
        .exports
        .unwrap();
    let pair = member_exports
        .entries
        .iter()
        .find(|entry| {
            entry
                .names
                .iter()
                .any(|symbol| symbol.text.starts_with("?pair@AbiMember"))
        })
        .unwrap();
    let pair_type_index = member_snapshot
        .debug_types(u64::from(pair.target_rva), &member_pdb)
        .unwrap()
        .procedure
        .type_index;
    let pair_type = members
        .procedures
        .iter()
        .find(|entry| entry.type_index == pair_type_index)
        .unwrap();
    assert!(pair_type.class_type_index.is_some() && pair_type.this_type_index.is_some());
    assert_eq!(pair_type.parameter_type_indices.len(), 2);
    assert_eq!(pair_type.attributes & 1, 1);

    assert!(matches!(
        read_catalog(&pe, &snapshot.pe, &member_pdb, budget, CANCEL),
        Err(Error::IdentityMismatch)
    ));
    let mut x86 = snapshot.pe.clone();
    x86.machine = 0x14c;
    assert!(matches!(
        read_catalog(&pe, &x86, &pdb, budget, CANCEL),
        Err(Error::Architecture)
    ));
}
