#![cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]

use aletheia_core::analysis::AnalysisSnapshot;
use aletheia_core::decompile::{
    DecompiledFunction, Renderer, ast, c_runtime, eval, render::Dialect,
};
use aletheia_core::ir::evaluate::{EvalError, Execution as IrExecution, Machine};
use aletheia_core::ir::frame::{StackRegion, UnwindReport};
use aletheia_core::ir::{Condition, Function, Gpr, Operation, Width, Xmm};
use aletheia_core::pe::function_catalog::FunctionSource;
use aletheia_core::{analysis, cancellation, pe};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use std::{env, fs};

#[path = "ast_calls/msvc.rs"]
mod ast_calls;
#[path = "ast_frame_alias/msvc.rs"]
mod ast_frame_alias;
#[path = "ast_lifts/msvc.rs"]
mod ast_lifts;
#[path = "ast_memory_loops/msvc.rs"]
mod ast_memory_loops;
#[path = "ast_selection/msvc.rs"]
mod ast_selection;
#[path = "ast_shifts/msvc.rs"]
mod ast_shifts;
#[path = "../../test-support/ast_constant_folding.rs"]
mod constant_folding_fixtures;
#[path = "../../test-support/corpus.rs"]
mod corpus;
#[path = "../../test-support/evidence.rs"]
mod evidence_checks;
#[path = "../../test-support/ast_memory.rs"]
mod memory_fixtures;
#[path = "../../test-support/msvc.rs"]
mod msvc;
#[path = "../../test-support/pe_builder.rs"]
mod pe_builder;
#[path = "ast_scalar/msvc.rs"]
mod scalar_moves;
#[path = "ast_setcc/msvc.rs"]
mod setcc;
#[path = "../../test-support/ast_split_joins.rs"]
mod split_join_fixtures;

fn assert_same_integer_state(
    ast: &aletheia_core::decompile::eval::Execution,
    ir: &aletheia_core::ir::evaluate::Execution,
) {
    for register in [Gpr::Rax, Gpr::Rdx, Gpr::Rsp] {
        assert_eq!(
            ast.machine.register(register),
            ir.machine.register(register),
            "{register:?}"
        );
    }
    assert_eq!(ast.machine.flags, ir.machine.flags);
    assert_eq!(ast.machine.direction_flag(), ir.machine.direction_flag());
    assert_eq!(ast.machine.memory_writes(), ir.machine.memory_writes());
    assert_eq!(ast.branches, ir.branches);
    assert_eq!(ast.return_address, Some(ir.return_address));
}

fn render_native(
    snapshot: &AnalysisSnapshot,
    entry: u64,
    budget: u32,
    renderer: Renderer,
) -> DecompiledFunction {
    snapshot
        .decompile_with_renderer(
            entry,
            budget,
            Default::default(),
            renderer,
            aletheia_core::cancellation::Cancellation::NEVER,
        )
        .unwrap()
}

fn leaf_ast(snapshot: &AnalysisSnapshot, ir: &Function) -> DecompiledFunction {
    render_native(snapshot, ir.entry_va, 128, Renderer::Ast)
}

fn compare_leaf(
    view: &DecompiledFunction,
    ir: &Function,
    max_steps: u32,
    state: impl Fn() -> Machine,
) -> Result<IrExecution, EvalError> {
    let ast = view.ast.as_ref().unwrap();
    let reference = state().with_memory_write_trace().run(ir, max_steps);
    let actual = eval::run(
        ast,
        state().with_memory_write_trace(),
        4096,
        aletheia_core::cancellation::Cancellation::NEVER,
    );
    match &reference {
        Ok(reference) => {
            let actual = actual.unwrap_or_else(|error| panic!("{error}\n{}", view.source));
            assert_same_integer_state(&actual, reference);
            assert_eq!(actual.switches, reference.switches);
            for register in [
                Xmm::Xmm0,
                Xmm::Xmm1,
                Xmm::Xmm2,
                Xmm::Xmm3,
                Xmm::Xmm4,
                Xmm::Xmm5,
            ] {
                assert_eq!(
                    actual.machine.zmm(register),
                    reference.machine.zmm(register),
                    "{} {register:?}",
                    ast.signature.name
                );
            }
            assert_eq!(actual.machine.mxcsr(), reference.machine.mxcsr());
            let returned = ast
                .signature
                .scalar_result
                .map(|width| reference.machine.xmm(Xmm::Xmm0) as u64 & width.width().mask())
                .or_else(|| {
                    ast.signature
                        .integer_result
                        .map(|width| reference.machine.register(Gpr::Rax) & width.mask())
                });
            assert_eq!(actual.return_value, returned, "{}", ast.signature.name);
        }
        Err(expected) => assert!(
            matches!(&actual, Err(eval::Error::Machine(error)) if error == expected),
            "expected {expected}, got {:?}\n{}",
            actual.err(),
            view.source
        ),
    }
    reference
}

fn compare_pdb_reader(
    image: &AnalysisSnapshot,
    ir: &Function,
    name: &str,
    object_size: u64,
    index_count: u64,
    pointee: Option<(u64, u64)>,
) {
    const STACK: u64 = 0x8000;
    const OBJECT: u64 = 0x9000;
    const POINTEE: u64 = 0xa000;
    fn bytes(size: u64, seed: u64) -> Vec<u8> {
        let mut bits = seed;
        (0..size)
            .map(|_| {
                bits = bits.wrapping_mul(0x9e37_79b9_7f4a_7c15).wrapping_add(1);
                (bits >> 56) as u8
            })
            .collect()
    }

    let ast = leaf_ast(image, ir);
    for seed in 0..64 {
        let mut object = bytes(object_size, seed);
        let child = pointee.map(|(offset, size)| {
            let offset = usize::try_from(offset).unwrap();
            object[offset..offset + 8].copy_from_slice(&POINTEE.to_le_bytes());
            bytes(size, !seed)
        });
        compare_leaf(&ast, ir, 120, || {
            let mut machine = Machine::default();
            machine
                .map_memory(STACK, 0x30_0000u64.to_le_bytes().to_vec(), false)
                .unwrap();
            machine.map_memory(OBJECT, object.clone(), false).unwrap();
            if let Some(child) = &child {
                machine.map_memory(POINTEE, child.clone(), false).unwrap();
            }
            machine.set_register(Gpr::Rsp, STACK);
            machine.set_register(Gpr::Rcx, OBJECT);
            machine.set_register(Gpr::Rdx, seed % index_count);
            machine
        })
        .unwrap_or_else(|error| panic!("{name} seed {seed}: {error}"));
    }
    println!("{name}: 64 PDB-backed AST and IR comparisons");
}

const NATIVE_REFERENCE: &str = r#"
import ctypes, json, sys

fixture = ctypes.WinDLL(sys.argv[1])
evaluate = fixture.integer_branch_loop
evaluate.argtypes = (ctypes.c_int32, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32))
evaluate.restype = ctypes.c_uint32
results = []
for value, count in json.loads(sys.argv[2]):
    observed = (ctypes.c_uint32 * 3)()
    result = evaluate(value, count, observed)
    results.append([result, list(observed)])
print(json.dumps(results))
"#;

const SWITCH_REFERENCE: &str = r#"
import ctypes, json, sys

fixture = ctypes.WinDLL(sys.argv[1])
evaluate = getattr(fixture, sys.argv[2])
inputs = json.loads(sys.argv[3])
evaluate.argtypes = ((ctypes.c_uint32,) * (len(inputs[0]) - 1)
                     + (ctypes.POINTER(ctypes.c_uint32),))
evaluate.restype = ctypes.c_uint32
results = []
for *selectors, initial in inputs:
    value = ctypes.c_uint32(initial)
    result = evaluate(*selectors, ctypes.byref(value))
    results.append([result, value.value])
print(json.dumps(results))
"#;

fn replay_switch_c(
    snapshot: &AnalysisSnapshot,
    entry: u64,
    fixture: &Path,
    export: &str,
    inputs: &impl serde::Serialize,
) -> Vec<(u32, u32)> {
    let request = serde_json::to_string(inputs).unwrap();
    let python = env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into());
    let observe = |dll: &Path| -> Vec<(u32, u32)> {
        let output = checked_output(
            Command::new(&python)
                .args(["-I", "-c", SWITCH_REFERENCE])
                .arg(dll)
                .args([export, &request]),
        );
        serde_json::from_slice(&output.stdout).unwrap()
    };
    let native = observe(fixture);
    check_fixture_c(snapshot, entry, export, &native, observe);
    native
}

fn check_fixture_c<T: std::fmt::Debug + PartialEq>(
    snapshot: &AnalysisSnapshot,
    entry: u64,
    export: &str,
    native: &[T],
    observe: impl Fn(&Path) -> Vec<T>,
) {
    let unit = rendered_fixture_unit(snapshot, entry, export);
    check_c_fixture_unit(export, &unit, native, observe);
}

fn rendered_fixture_unit(snapshot: &AnalysisSnapshot, entry: u64, export: &str) -> String {
    let preview = snapshot
        .decompile_c_preview(
            entry,
            500,
            Default::default(),
            cancellation::Cancellation::NEVER,
        )
        .unwrap();
    let view = preview.decompiled;
    assert_eq!(
        view.dialect,
        Some(Dialect::C),
        "{export}: {:?}\n{}",
        preview.engines,
        view.source
    );
    let symbol = &view.ast.as_ref().unwrap().signature.name;
    format!(
        "#pragma comment(linker, \"/EXPORT:{export}={symbol}\")\n{}",
        view.source
    )
}

fn check_c_fixture_unit<T: std::fmt::Debug + PartialEq>(
    export: &str,
    unit: &str,
    native: &[T],
    observe: impl Fn(&Path) -> Vec<T>,
) {
    check_linked_c_fixture_unit(export, unit, &[], native, observe);
}

fn check_linked_c_fixture_unit<T: std::fmt::Debug + PartialEq>(
    export: &str,
    unit: &str,
    objects: &[PathBuf],
    native: &[T],
    observe: impl Fn(&Path) -> Vec<T>,
) {
    let source = new_scratch().join(format!("{export}_rendered.c"));
    fs::write(&source, c_runtime::direct_memory_unit(unit)).unwrap();
    let compiler = msvc_x64_cl();
    for level in ["/Od", "/O2"] {
        let rebuilt = msvc::build_fixture(
            &compiler,
            &source,
            &new_scratch(),
            level,
            false,
            objects,
            &["/std:c17", "/we4013"],
        )
        .unwrap();
        let actual = observe(&rebuilt);
        assert_eq!(actual.len(), native.len());
        for (index, (actual, expected)) in actual.iter().zip(native).enumerate() {
            assert_eq!(
                actual, expected,
                "{export} at {level}, case {index}\n{unit}"
            );
        }
        println!(
            "{export} -> {level}: {} recompiled C comparisons",
            native.len()
        );
    }
}

const CALL_TRACE_HEADER: &str = include_str!("fixtures/ir_call_trace.h");
type CallObservation = (u64, Vec<(u32, Vec<u64>)>);

fn build_traced_call_fixture(compiler: &Path, source: &Path, level: &str) -> PathBuf {
    msvc::build_fixture(
        compiler,
        source,
        &new_scratch(),
        level,
        false,
        &[],
        &["/std:c17", "/we4013", "/DALETHEIA_TRACE_CALLS"],
    )
    .unwrap()
}

fn observe_call_trace(python: &std::ffi::OsStr, dll: &Path, request: &str) -> Vec<CallObservation> {
    const RUNNER: &str = r#"
import ctypes as ct, json, sys

class FixtureCall(ct.Structure):
    _fields_ = [("callee", ct.c_uint32), ("argc", ct.c_uint32), ("args", ct.c_uint64 * 6)]

class FixtureTrace(ct.Structure):
    _fields_ = [("count", ct.c_uint32), ("calls", FixtureCall * 2)]

call = ct.WinDLL(sys.argv[1]).traced_fixture_entry
call.argtypes = (ct.c_uint32, ct.POINTER(FixtureTrace))
call.restype = ct.c_uint64
results = []
for value in json.loads(sys.argv[2]):
    trace = FixtureTrace()
    result = call(value, ct.byref(trace))
    assert trace.count <= len(trace.calls), (value, trace.count)
    calls = trace.calls[:trace.count]
    assert all(item.argc <= len(item.args) for item in calls), value
    results.append((result, [(item.callee, list(item.args[:item.argc])) for item in calls]))
print(json.dumps(results))
"#;
    let output = checked_output(
        Command::new(python)
            .args(["-I", "-c", RUNNER])
            .arg(dll)
            .arg(request),
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

const RECORD_REFERENCE: &str = r#"
import ctypes, json, sys

fixture = ctypes.WinDLL(sys.argv[1])
update = fixture.update_record
update.argtypes = (ctypes.c_void_p,)
update.restype = ctypes.c_uint32
results = []
for data in json.loads(sys.argv[2]):
    record = (ctypes.c_uint64 * 3).from_buffer_copy(bytes(data))
    result = update(record)
    results.append([result, list(bytes(record))])
print(json.dumps(results))
"#;

const INDEXED_REFERENCE: &str = r#"
import ctypes, json, sys

fixture = ctypes.WinDLL(sys.argv[1])
update = fixture.update_sample
update.argtypes = (ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint16)
update.restype = ctypes.c_uint32
results = []
for index, increment, initial in json.loads(sys.argv[2]):
    record = (ctypes.c_uint64 * 6).from_buffer_copy(bytes(initial))
    result = update(record, index, increment)
    results.append([result, list(bytes(record))])
print(json.dumps(results))
"#;

const TREE_REFERENCE: &str = r#"
import ctypes, json, sys

fixture = ctypes.WinDLL(sys.argv[1])
update = fixture.update_tree
update.argtypes = (ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32)
update.restype = ctypes.c_uint32
results = []
for index, increment, raw_root, raw_child, raw_values in json.loads(sys.argv[2]):
    root = (ctypes.c_uint64 * 2).from_buffer_copy(bytes(raw_root))
    child = (ctypes.c_uint64 * 2).from_buffer_copy(bytes(raw_child))
    values = (ctypes.c_uint64 * 3).from_buffer_copy(bytes(raw_values))
    root[1] = ctypes.addressof(child)
    child[1] = ctypes.addressof(values)
    initial_root, initial_child = bytes(root), bytes(child)
    result = update(root, index, increment)
    results.append([result, list(bytes(values)), bytes(root) == initial_root and bytes(child) == initial_child])
print(json.dumps(results))
"#;

const STACK_RECORD_REFERENCE: &str = r#"
import ctypes, json, sys

fixture = ctypes.WinDLL(sys.argv[1])
update = fixture.stack_record_values
update.argtypes = (ctypes.c_uint16, ctypes.c_uint64, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint64))
update.restype = ctypes.c_uint32
results = []
for flags, payload, count in json.loads(sys.argv[2]):
    output = (ctypes.c_uint64 * 3)()
    result = update(flags, payload, count, output)
    results.append([result, list(output)])
print(json.dumps(results))
"#;

const CALL_REFERENCE: &str = r#"
import ctypes, json, sys
fixture = ctypes.WinDLL(sys.argv[1])
call = fixture.call_mix
call.argtypes = (ctypes.POINTER(ctypes.c_uint32), ctypes.c_uint32)
call.restype = ctypes.c_uint32
results = []
for initial, value in json.loads(sys.argv[2]):
    output = (ctypes.c_uint32 * 3)(initial, initial, initial)
    result = call(output, value)
    results.append([result, list(output)])
print(json.dumps(results))
"#;

fn checked_output(command: &mut Command) -> Output {
    let output = command
        .output()
        .unwrap_or_else(|error| panic!("{command:?}: {error}"));
    assert!(
        output.status.success(),
        "{command:?} exited {}\n{}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn msvc_x64_cl() -> PathBuf {
    if let Some(path) = env::var_os("ALETHEIA_TEST_CL") {
        return fs::canonicalize(path).expect("ALETHEIA_TEST_CL must identify x64 cl.exe");
    }
    let program_files = PathBuf::from(env::var_os("ProgramFiles(x86)").unwrap());
    let vswhere = program_files.join("Microsoft Visual Studio/Installer/vswhere.exe");
    let result = checked_output(Command::new(vswhere).args([
        "-latest",
        "-products",
        "*",
        "-requires",
        "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
        "-find",
        "VC/Tools/MSVC/**/bin/Hostx64/x64/cl.exe",
    ]));
    let paths = String::from_utf8(result.stdout).unwrap();
    paths
        .lines()
        .map(str::trim)
        .map(PathBuf::from)
        .find(|path| path.is_file())
        .expect("install the MSVC x64 tools or set ALETHEIA_TEST_CL")
}

fn build_masm_fixture(name: &str, exports: &[&str], scratch: &Path) -> PathBuf {
    let cl = msvc_x64_cl();
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(format!("{name}.asm"));
    let object = format!("{name}.obj");
    let dll = format!("{name}.dll");
    checked_output(
        Command::new(cl.with_file_name("ml64.exe"))
            .current_dir(scratch)
            .args(["/nologo", "/c", &format!("/Fo{object}")])
            .arg(source),
    );
    checked_output(
        Command::new(cl.with_file_name("link.exe"))
            .current_dir(scratch)
            .env_remove("LINK")
            .env_remove("_LINK_")
            .args([
                "/NOLOGO",
                "/DLL",
                "/NOENTRY",
                "/NODEFAULTLIB",
                "/MACHINE:X64",
                "/INCREMENTAL:NO",
                "/NOIMPLIB",
                &format!("/OUT:{dll}"),
            ])
            .args(exports.iter().map(|name| format!("/EXPORT:{name}")))
            .arg(object),
    );
    check_fixture_evidence(scratch.join(dll))
}

fn build(cl: &Path, source: &Path, output: &Path, optimization: &str) -> PathBuf {
    build_fixture(cl, source, output, optimization, false, &[], &[])
}

fn build_fixture(
    cl: &Path,
    source: &Path,
    output: &Path,
    optimization: &str,
    symbols: bool,
    libraries: &[PathBuf],
    compiler_flags: &[&str],
) -> PathBuf {
    let stem = source.file_stem().unwrap().to_str().unwrap();
    let object = format!("{stem}.obj");
    let dll = format!("{stem}.dll");
    let mut compile = Command::new(cl);
    compile
        .current_dir(output)
        .env_remove("CL")
        .env_remove("_CL_")
        .args(["/nologo", "/c", optimization, "/GS-", "/Zl"])
        .args(compiler_flags)
        .arg(format!("/Fo{object}"))
        .arg(source);
    if symbols {
        compile.arg("/Z7");
    }
    checked_output(&mut compile);
    let mut link = Command::new(cl.with_file_name("link.exe"));
    link.current_dir(output)
        .env_remove("LINK")
        .env_remove("_LINK_")
        .args([
            "/NOLOGO",
            "/DLL",
            "/NOENTRY",
            "/NODEFAULTLIB",
            "/MACHINE:X64",
            "/INCREMENTAL:NO",
            "/NOIMPLIB",
        ])
        .arg(format!("/OUT:{dll}"))
        .arg(&object)
        .args(libraries);
    if symbols {
        link.arg("/DEBUG:FULL").arg(format!("/PDB:{stem}.pdb"));
    }
    checked_output(&mut link);
    check_fixture_evidence(output.join(dll))
}

fn check_fixture_evidence(path: PathBuf) -> PathBuf {
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&path).unwrap());
    assert!(snapshot.pe.ok, "{path:?}: {:?}", snapshot.pe.error);
    let mut functions = 0;
    let mut compared_lines = 0;
    for candidate in &snapshot.function_catalog.candidates {
        if !candidate.sources.iter().any(|source| {
            matches!(
                source,
                FunctionSource::Export | FunctionSource::ExceptionRange
            )
        }) {
            continue;
        }
        let rva = u64::from(candidate.rva);
        let ir = snapshot.lift_ir(rva, 1000).unwrap();
        let legacy = render_native(&snapshot, rva, 1000, Renderer::Legacy);
        let evidence = render_native(&snapshot, rva, 1000, Renderer::Ast);
        let default = snapshot.decompile(rva, 1000).unwrap();
        assert_eq!(default.source, evidence.source, "{path:?} {rva:#x}");
        assert_eq!(default.source_locations, evidence.source_locations);
        assert_eq!(default.control_flow, evidence.control_flow);
        assert_eq!(default.dialect, evidence.dialect);
        assert!(default.ast.is_none() && default.tokens.is_empty());
        let ast = evidence
            .ast
            .as_ref()
            .unwrap_or_else(|| panic!("{path:?} {rva:#x}: {:?}", evidence.warnings));
        assert!(
            ast::check::validate(ast, Some(&ir)).is_empty(),
            "{path:?} {rva:#x}"
        );
        let legacy_flow = legacy.control_flow.unwrap();
        let flow = evidence.control_flow.unwrap();
        assert!(
            flow.gotos <= legacy_flow.gotos,
            "{path:?} {rva:#x}: AST has {} gotos, legacy has {}\n{}",
            flow.gotos,
            legacy_flow.gotos,
            evidence.source
        );
        let closed_table_defaults: BTreeSet<_> = ast
            .stmts
            .iter()
            .filter_map(|statement| {
                let ast::StmtKind::Switch {
                    selector,
                    default: Some(default),
                    guard,
                    ..
                } = &statement.kind
                else {
                    return None;
                };
                let ast::ExprKind::Intrinsic {
                    native: Some(ast::NativeIntrinsic::JumpTable { table, .. }),
                    ..
                } = &ast.exprs[selector.0 as usize].kind
                else {
                    return None;
                };
                let missing = guard.as_ref().map_or(*default, |guard| guard.unresolved);
                (table.outside_loader_slots
                    && matches!(
                        &ast.stmts[missing.0 as usize].kind,
                        ast::StmtKind::Block(items) if items.is_empty()
                    ))
                .then_some(missing.0)
            })
            .collect();
        assert_eq!(
            flow.unresolved_transfers + closed_table_defaults.len(),
            legacy_flow.unresolved_transfers,
            "{path:?} {rva:#x}"
        );
        assert_eq!(
            flow.unresolved_transfers,
            ast.metrics.unresolved_transfers as usize
        );
        let lexed_gotos = evidence
            .tokens
            .iter()
            .filter(|token| {
                token.kind == aletheia_core::decompile::render::TokenKind::Keyword
                    && &evidence.source[token.start..token.start + token.len] == "goto"
            })
            .count();
        assert_eq!(flow.gotos, lexed_gotos, "{path:?} {rva:#x}");
        let mut seh_anchors = Vec::new();
        for scope in ir.seh.iter().flat_map(|table| &table.scopes) {
            use aletheia_core::pe::seh::Action;
            seh_anchors.extend([scope.begin_rva, scope.record_rva]);
            match scope.action {
                Action::Except {
                    filter_rva,
                    landing_rva,
                } => {
                    seh_anchors.extend(filter_rva);
                    seh_anchors.push(landing_rva);
                }
                Action::Finally { funclet_rva } => seh_anchors.push(funclet_rva),
            }
        }
        let mut exception_anchors: BTreeSet<_> = seh_anchors
            .into_iter()
            .map(|rva| snapshot.pe.image_base + u64::from(rva))
            .collect();
        if let Some(table) = &ir.cxx_eh {
            exception_anchors.extend(
                table
                    .try_blocks
                    .iter()
                    .map(|block| block.record_rva)
                    .chain(table.unwind_map.iter().map(|step| step.record_rva))
                    .map(|rva| snapshot.pe.image_base + u64::from(rva)),
            );
        }
        for handler in inline_exception_handlers(&evidence) {
            if let Some(native) = &handler.native {
                for body in [
                    Some(handler.body),
                    native.filter.as_ref().map(|filter| filter.body),
                ]
                .into_iter()
                .flatten()
                {
                    for instruction in fixture_handler_statements(ast, body) {
                        exception_anchors
                            .extend(instruction.origins.iter().map(|origin| origin.va));
                    }
                }
            }
        }
        let line_count = evidence.source.lines().count();
        let mut previous_line = 0;
        for location in &evidence.source_locations {
            assert!(
                (previous_line + 1..=line_count).contains(&location.line),
                "{path:?} {rva:#x}: {location:?}"
            );
            assert!(
                ir.instructions
                    .binary_search_by_key(&location.address, |instruction| instruction.source.va)
                    .is_ok()
                    || exception_anchors.contains(&location.address),
                "{path:?} {rva:#x}: {location:?}"
            );
            previous_line = location.line;
        }
        let mapped = |result: &DecompiledFunction| {
            let lines: Vec<_> = result.source.lines().collect();
            let mut by_address = std::collections::BTreeMap::<u64, Vec<String>>::new();
            for location in &result.source_locations {
                let line = lines[location.line - 1].trim();
                if matches!(line, "try {" | "__try {")
                    || line.starts_with("* __try [RVA ")
                    || line.starts_with("* __except (")
                    || line.starts_with("*     landing at RVA ")
                    || line.starts_with("* __finally (cleanup at RVA ")
                {
                    continue;
                }
                by_address
                    .entry(location.address)
                    .or_default()
                    .push(line.into());
            }
            by_address
        };
        let legacy_at = mapped(&legacy);
        let evidence_at = mapped(&evidence);
        for instruction in &ir.instructions {
            if matches!(
                instruction.operation,
                Operation::Jump { .. }
                    | Operation::Branch { .. }
                    | Operation::Return { .. }
                    | Operation::Unknown { .. }
            ) {
                continue;
            }
            let va = instruction.source.va;
            if let Some(expected) = legacy_at.get(&va) {
                if matches!(instruction.operation, Operation::Compare { .. })
                    && ast.elided.iter().any(|entry| {
                        entry.va == va && entry.reason == ast::ElisionReason::DeadFlags
                    })
                {
                    assert!(
                        matches!(expected.as_slice(), [line] if evidence_checks::is_comparison_definition(line)),
                        "{path:?} {rva:#x}: instruction {va:#x}"
                    );
                    assert!(
                        !evidence_at.contains_key(&va),
                        "{path:?} {rva:#x}: instruction {va:#x}"
                    );
                    continue;
                }
                let expected = expected
                    .iter()
                    .map(|line| {
                        if let Some(effect) = evidence_checks::comparison_effect(line) {
                            assert!(ast.diagnostics.iter().any(|note| note.va == Some(va)
                                && note.code == "lower.short_circuit_evidence"));
                            effect
                        } else {
                            line.clone()
                        }
                    })
                    .collect::<Vec<_>>();
                let evidence_at_va = evidence_at.get(&va).map(|lines| {
                    lines
                        .iter()
                        .map(|line| {
                            evidence_checks::comparison_effect(line).unwrap_or_else(|| line.clone())
                        })
                        .collect::<Vec<_>>()
                });
                assert_eq!(
                    evidence_at_va.as_ref(),
                    Some(&expected),
                    "{path:?} {rva:#x}: instruction {va:#x}"
                );
                compared_lines += expected.len();
            }
        }
        functions += 1;
    }
    println!(
        "AST evidence: {}: {functions} functions, {compared_lines} legacy lines",
        path.display()
    );
    path
}

fn new_scratch() -> PathBuf {
    static NEXT_SCRATCH: AtomicU64 = AtomicU64::new(0);
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let sequence = NEXT_SCRATCH.fetch_add(1, Ordering::Relaxed);
    let scratch = env::temp_dir().join(format!(
        "aletheia-ir-msvc-{}-{stamp}-{sequence}",
        std::process::id()
    ));
    fs::create_dir(&scratch).unwrap();
    println!("MSVC fixture artifacts: {}", scratch.display());
    scratch
}

#[test]
#[ignore = "requires the MSVC x64 assembler, Windows Python, AVX, and SSE4.1"]
fn win64_legacy_packed_dwords_match_masm() {
    if !std::is_x86_feature_detected!("avx") || !std::is_x86_feature_detected!("sse4.1") {
        eprintln!("SKIP: native packed-integer fixture needs AVX and SSE4.1");
        return;
    }
    let names = [
        "dword_add_register",
        "dword_add_memory",
        "dword_mul_register",
        "dword_mul_memory",
        "dword_min_register",
        "dword_min_memory",
        "dword_max_register",
        "dword_max_memory",
        "dword_square",
        "xmm_shift_0",
        "xmm_shift_1",
        "xmm_shift_4",
        "xmm_shift_8",
        "xmm_shift_15",
        "xmm_shift_16",
        "xmm_shift_255",
    ];
    let scratch = new_scratch();
    let fixture = build_masm_fixture("ir_legacy_packed_dword", &names, &scratch);
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
    let edges = [
        0u32,
        1,
        0x7fff_ffff,
        0x8000_0000,
        u32::MAX,
        0x8000_0001,
        0xffff_0000,
        3,
    ];
    let inputs: Vec<([u32; 8], [u32; 4])> = (0..64)
        .map(|seed| {
            let left = std::array::from_fn(|i| match i {
                0..=3 => edges[(seed + i) % edges.len()],
                _ => 0x89ab_cdefu32
                    .wrapping_mul(1 + seed as u32)
                    .rotate_left(i as u32 * 3),
            });
            let right = std::array::from_fn(|i| edges[(seed / 8 + i * 3) % edges.len()]);
            (left, right)
        })
        .collect();
    let plan = scratch.join("packed-inputs.json");
    fs::write(&plan, serde_json::to_vec(&(names, &inputs)).unwrap()).unwrap();
    let native_reference = r#"
import ctypes, json, sys
dll = ctypes.WinDLL(sys.argv[1])
with open(sys.argv[2], encoding="utf-8") as plan:
    names, inputs = json.load(plan)

def aligned(words):
    scratch = ctypes.create_string_buffer(len(words) * 4 + 15)
    address = (ctypes.addressof(scratch) + 15) & ~15
    raw = (ctypes.c_uint32 * len(words))(*words)
    ctypes.memmove(address, raw, ctypes.sizeof(raw))
    return scratch, address

observed = []
for name in names:
    call = getattr(dll, name)
    call.argtypes = [ctypes.c_void_p] * 3
    call.restype = None
    results = []
    for left, right in inputs:
        left_buffer, left_address = aligned(left)
        right_buffer, right_address = aligned(right)
        output = (ctypes.c_uint32 * 8)()
        call(left_address, right_address, ctypes.addressof(output))
        results.append(list(output))
    observed.append(results)
print(json.dumps(observed))
"#;
    let python = env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into());
    let observe = |dll: &Path| -> Vec<Vec<[u32; 8]>> {
        let result = checked_output(
            Command::new(&python)
                .args(["-I", "-c", native_reference])
                .arg(dll)
                .arg(&plan),
        );
        serde_json::from_slice(&result.stdout).unwrap()
    };
    let observations = observe(&fixture);
    let runtime = assemble_runtime_fixture("vector_memory", c_runtime::VECTOR_MEMORY_X64);
    let mut unit = c_runtime::VECTOR_MEMORY_HOOKS.to_owned();
    for name in names {
        let entry = ast_lifts::export_rva(&snapshot, name);
        unit.push_str(&rendered_fixture_unit(&snapshot, entry, name));
        unit.push('\n');
    }
    check_linked_c_fixture_unit(
        "legacy_packed_dword",
        &unit,
        &[runtime.join("vector_memory.obj")],
        &observations,
        observe,
    );
    assert_eq!(observations.len(), names.len());
    for (name, vectors) in names.into_iter().zip(observations) {
        let entry = ast_lifts::export_rva(&snapshot, name);
        let ir = snapshot.lift_ir(entry, 64).unwrap();
        let evidence = leaf_ast(&snapshot, &ir);
        assert_eq!(
            evidence.control_flow.unwrap().unresolved_transfers,
            0,
            "{name}"
        );
        assert!(
            ast::check::validate(evidence.ast.as_ref().unwrap(), Some(&ir)).is_empty(),
            "{name}"
        );
        assert_eq!(
            ir.instructions
                .iter()
                .filter(|instruction| matches!(
                    instruction.operation,
                    Operation::PackedDword { .. } | Operation::ShiftXmmBytesRight { .. }
                ))
                .count(),
            1,
            "{name}"
        );
        assert_eq!(vectors.len(), inputs.len());
        for (seed, (&(left, right), witnessed)) in inputs.iter().zip(vectors).enumerate() {
            const LEFT: u64 = 0x9000;
            const RIGHT: u64 = 0xa000;
            const OUTPUT: u64 = 0xb000;
            assert_eq!(
                witnessed[4..],
                left[4..],
                "{name} case {seed} changed upper YMM"
            );
            let state = || {
                let mut machine = Machine::default();
                machine.map_memory(0x8000, vec![0; 8], false).unwrap();
                machine
                    .map_memory(
                        LEFT,
                        left.into_iter().flat_map(u32::to_le_bytes).collect(),
                        false,
                    )
                    .unwrap();
                machine
                    .map_memory(
                        RIGHT,
                        right.into_iter().flat_map(u32::to_le_bytes).collect(),
                        false,
                    )
                    .unwrap();
                machine.map_memory(OUTPUT, vec![0; 32], true).unwrap();
                machine.set_register(Gpr::Rsp, 0x8000);
                machine.set_register(Gpr::Rcx, LEFT);
                machine.set_register(Gpr::Rdx, RIGHT);
                machine.set_register(Gpr::R8, OUTPUT);
                machine
            };
            let comparison = compare_leaf(&evidence, &ir, 32, state).unwrap();
            for (lane, want) in witnessed.into_iter().enumerate() {
                assert_eq!(
                    comparison
                        .machine
                        .read_memory(OUTPUT + lane as u64 * 4, Width::W32),
                    Ok(u64::from(want)),
                    "{name} case {seed}, dword {lane}"
                );
            }
        }
        println!("{name}: {} native packed comparisons", inputs.len());
    }
}

#[test]
#[ignore = "requires the MSVC x64 assembler and Windows Python"]
fn win64_bit_scans_match_masm() {
    use aletheia_core::cancellation::Cancellation;

    let names = [
        "bsf_reg16",
        "bsf_reg32",
        "bsf_reg64",
        "bsf_mem16",
        "bsf_mem32",
        "bsf_mem64",
        "bsf_alias",
        "bsr_reg16",
        "bsr_reg32",
        "bsr_reg64",
        "bsr_mem16",
        "bsr_mem32",
        "bsr_mem64",
        "bsr_alias",
        "bsr_nonzero",
    ];
    let fixture = build_masm_fixture("ir_bsf", &names, &new_scratch());
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
    let inputs: Vec<_> = [0, u64::MAX, 0xaaaa_aaaa_5555_5555, 0x1234_5678_9000_0000]
        .into_iter()
        .chain((0..64).map(|index| 1u64 << index))
        .collect();
    let python = env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into());
    let native_reference = r#"
import ctypes, json, sys
dll = ctypes.WinDLL(sys.argv[1])
name = sys.argv[2]
native = getattr(dll, name)
native.argtypes = [ctypes.c_void_p if "_mem" in name else ctypes.c_uint64]
native.restype = ctypes.c_uint64
values = json.loads(sys.argv[3])
def call(value):
    if "_mem" in name:
        cell = ctypes.c_uint64(value)
        return native(ctypes.byref(cell))
    return native(value)
print(json.dumps([call(v) for v in values]))
"#;
    let request = serde_json::to_string(&inputs).unwrap();
    for name in names {
        let rva = ast_lifts::export_rva(&snapshot, name);
        let lifted = snapshot.lift_ir(rva, 64).unwrap();
        let view = leaf_ast(&snapshot, &lifted);
        assert_eq!(view.control_flow.unwrap().unresolved_transfers, 0);
        assert!(ast::check::validate(view.ast.as_ref().unwrap(), Some(&lifted)).is_empty());
        assert_eq!(
            lifted
                .instructions
                .iter()
                .filter(|row| match row.operation {
                    Operation::BitScanForward { .. } => name.starts_with("bsf_"),
                    Operation::BitScanReverse { .. } => name.starts_with("bsr_"),
                    _ => false,
                })
                .count(),
            1
        );
        let observe = |dll: &Path| -> Vec<u64> {
            let native = checked_output(
                Command::new(&python)
                    .args(["-I", "-c", native_reference])
                    .arg(dll)
                    .args([name, &request]),
            );
            serde_json::from_slice(&native.stdout).unwrap()
        };
        let observations = observe(&fixture);
        assert_eq!(observations.len(), inputs.len());
        let memory = name.contains("_mem");
        let alias = name.ends_with("_alias");
        let forced = name == "bsr_nonzero";
        let reverse = name.starts_with("bsr_");
        let width = if name.ends_with("16") {
            Width::W16
        } else if name.ends_with("32") || forced {
            Width::W32
        } else {
            Width::W64
        };
        let unit = rendered_fixture_unit(&snapshot, rva, name);
        assert_eq!(unit.contains("bit_scan_zero"), !forced, "{unit}");
        if memory {
            assert_eq!(
                unit.matches(&format!("load_u{}(", width.bits())).count(),
                2,
                "one declaration and one exact-width load\n{unit}"
            );
        }
        check_c_fixture_unit(name, &unit, &observations, observe);
        for (&value, native_value) in inputs.iter().zip(observations) {
            let truncated = (value & width.mask()) | u64::from(forced);
            let want = if truncated == 0 {
                0xfeed_face_cafe_beef
            } else {
                let high = if width == Width::W16 {
                    0xaa55_1020_cafe_0000
                } else {
                    0
                };
                let index = if reverse {
                    u64::BITS - 1 - truncated.leading_zeros()
                } else {
                    truncated.trailing_zeros()
                };
                high | u64::from(index)
            };
            assert_eq!(native_value, want, "{name} input {value:#x}");
            let state = || {
                let mut machine = Machine::default();
                machine.map_memory(0x8000, vec![0; 8], false).unwrap();
                machine
                    .map_memory(0x9000, value.to_le_bytes().to_vec(), false)
                    .unwrap();
                machine.set_register(Gpr::Rsp, 0x8000);
                machine.set_register(Gpr::Rcx, if memory { 0x9000 } else { value });
                machine
            };
            let reference = compare_leaf(&view, &lifted, 32, state).unwrap();
            assert_eq!(reference.machine.known_register(Gpr::Rax), Ok(want));
            assert_eq!(reference.machine.flags.zero, Some(truncated == 0));
            let evaluation =
                eval::run(view.ast.as_ref().unwrap(), state(), 32, Cancellation::NEVER).unwrap();
            assert_eq!(evaluation.return_value, Some(want));
            if alias {
                assert!(view.source.contains("flags.ZF"));
            }
        }
        println!("{name}: {} native bit scan comparisons", inputs.len());
    }
}

#[test]
#[ignore = "requires the MSVC x64 C compiler and Windows Python"]
fn win64_c_preview_recompiles_the_structured_golden() {
    const GOLDEN: &str = include_str!("fixtures/ast_structured.golden.c");
    let inputs: Vec<_> = [
        0,
        1,
        7,
        8,
        9,
        10,
        0xffff,
        0x10000,
        0x7fff_fffe,
        0x7fff_ffff,
        0x8000_0000,
        0x8000_0001,
        0x9876_5432,
        0xffff_fff7,
        0xffff_fffe,
        u32::MAX,
    ]
    .into_iter()
    .flat_map(|a| {
        (0..16u32).map(move |n| {
            let initial = if a as i32 >= 0 {
                a ^ 9
            } else {
                a.wrapping_add(7)
            };
            ([a, n], initial.wrapping_add(n * (n + 1) / 2))
        })
    })
    .collect();
    assert_win64_c_returns(GOLDEN, &inputs);
}

#[test]
#[ignore = "requires the MSVC x64 C compiler and Windows Python"]
fn win64_c_preview_recompiles_test_ordering_branches() {
    type Predicate = fn(u32) -> bool;

    let values = [0, 1, 7, 0x7fff_ffff, 0x8000_0000, 0x8000_0001, u32::MAX];
    let conditions: [(u8, Predicate); 6] = [
        (0x7c, |bits| (bits as i32) < 0),  // jl
        (0x7d, |bits| (bits as i32) >= 0), // jge
        (0x7e, |bits| (bits as i32) <= 0), // jle
        (0x7f, |bits| (bits as i32) > 0),  // jg
        (0x76, |bits| bits == 0),          // jbe
        (0x77, |bits| bits != 0),          // ja
    ];
    for (opcode, taken) in conditions {
        let code = [
            0x85, 0xd1, // test ecx, edx
            opcode, 6, // jump to the second return
            0xb8, 1, 0, 0, 0, 0xc3, // return 1
            0xb8, 2, 0, 0, 0, 0xc3, // return 2
        ];
        let mut image = pe_builder::PeBuilder::pe32_plus();
        let text = image.section(".text", &code, pe_builder::CODE);
        let snapshot = AnalysisSnapshot::from_bytes(image.entry(text, 0).build().bytes);
        let report = render_native(
            &snapshot,
            u64::from(pe_builder::SECTION_ALIGNMENT),
            64,
            Renderer::C,
        );
        assert_eq!(
            report.dialect,
            Some(Dialect::C),
            "{opcode:#x}: {}",
            report.source
        );
        let cases: Vec<_> = values
            .into_iter()
            .flat_map(|a| {
                values
                    .into_iter()
                    .map(move |b| ([a, b], 1 + u32::from(taken(a & b))))
            })
            .collect();
        assert_win64_c_returns(&report.source, &cases);
    }
}

#[test]
#[ignore = "requires the MSVC x64 C compiler and Windows Python"]
fn win64_c_preview_recompiles_split_joins() {
    let values = [0u32, 1, 0x8000_0000, u32::MAX];
    for fixture in split_join_fixtures::swap_loops() {
        let mut pe = pe_builder::PeBuilder::pe32_plus();
        let text = pe.section(".text", &fixture.code, pe_builder::CODE);
        let snapshot = AnalysisSnapshot::from_bytes(pe.entry(text, 0).build().bytes);
        let entry = u64::from(pe_builder::SECTION_ALIGNMENT);
        let report = render_native(&snapshot, entry, 64, Renderer::C);
        assert_eq!(
            report.dialect,
            Some(Dialect::C),
            "{}: {:?}",
            fixture.name,
            report.warnings
        );
        for &offset in fixture.predecessors {
            assert!(
                report
                    .source_locations
                    .iter()
                    .any(|line| { line.address == snapshot.pe.image_base + entry + offset }),
                "{}: missing source for edge at {offset:#x}",
                fixture.name
            );
        }
        let first = u32::from(!fixture.allows_zero);
        let mut cases = Vec::new();
        for a in values {
            for b in values {
                for n in first..first + 16 {
                    cases.push(([a, b, n], if n.is_multiple_of(2) { a } else { b }));
                }
            }
        }
        println!("{}", fixture.name);
        assert_win64_c_returns(&report.source, &cases);
    }
}

#[test]
#[ignore = "requires the MSVC x64 C compiler and Windows Python"]
fn win64_c_preview_recompiles_partial_writes_after_elision() {
    let setup = [
        0x41, 0xba, 0x78, 0x56, 0x34, 0x12, // mov r10d,12345678h
        0x41, 0xb2, 0xab, // mov r10b,0abh
    ];
    let tails: [(&[u8], u32, bool); 2] = [
        (&[0x41, 0x0f, 0xb6, 0xc2], 0xab, true),   // movzx eax,r10b
        (&[0x44, 0x89, 0xd0], 0x1234_56ab, false), // mov eax,r10d
    ];
    for (tail, constant, dead) in tails {
        let code = [setup.as_slice(), tail, &[0x01, 0xc8, 0xc3]].concat(); // add eax,ecx; ret
        let mut pe = pe_builder::PeBuilder::pe32_plus();
        let text = pe.section(".text", &code, pe_builder::CODE);
        let snapshot = AnalysisSnapshot::from_bytes(pe.entry(text, 0).build().bytes);
        let entry = u64::from(pe_builder::SECTION_ALIGNMENT);
        let report = render_native(&snapshot, entry, 64, Renderer::C);
        assert_eq!(report.dialect, Some(Dialect::C), "{:?}", report.warnings);
        let elided = &report.ast.as_ref().unwrap().elided;
        assert_eq!(
            elided.iter().any(|item| {
                item.va == snapshot.pe.image_base + entry
                    && item.reason == ast::ElisionReason::DeadRegister
            }),
            dead
        );
        assert_eq!(report.source.contains(" & 0x"), !dead);
        let cases: Vec<_> = [0u32, u32::MAX - 127]
            .into_iter()
            .flat_map(|base| {
                (0..128).map(move |index| {
                    let input = base + index;
                    ([input], input.wrapping_add(constant))
                })
            })
            .collect();
        println!("dead initial write: {dead}");
        assert_win64_c_returns(&report.source, &cases);
    }
}

#[test]
#[ignore = "requires the MSVC x64 C compiler and Windows Python"]
fn win64_c_preview_recompiles_proven_constants_and_dynamic_joins() {
    type Fixture = (&'static [u8], fn(u32) -> u32);
    let fixtures: [Fixture; 2] = [
        (constant_folding_fixtures::BITWISE_CHAIN, |arg| {
            arg.wrapping_add(0xdd)
        }),
        (constant_folding_fixtures::DIFFERENT_JOIN_INPUTS, |arg| {
            if arg == 0 { 9 } else { 7 }
        }),
    ];
    for (code, expected) in fixtures {
        let mut pe = pe_builder::PeBuilder::pe32_plus();
        let text = pe.section(".text", code, pe_builder::CODE);
        let snapshot = AnalysisSnapshot::from_bytes(pe.entry(text, 0).build().bytes);
        let entry = u64::from(pe_builder::SECTION_ALIGNMENT);
        let report = render_native(&snapshot, entry, 64, Renderer::C);
        assert_eq!(report.dialect, Some(Dialect::C), "{:?}", report.warnings);
        let cases: Vec<_> = [0u32, u32::MAX - 127]
            .into_iter()
            .flat_map(|base| {
                (0..128).map(move |index| {
                    let arg = base + index;
                    ([arg], expected(arg))
                })
            })
            .collect();
        assert_win64_c_returns(&report.source, &cases);
    }
}

#[test]
#[ignore = "requires the MSVC x64 C compiler and Windows Python"]
fn win64_c_preview_recompiles_captured_memory_predicates() {
    let captured = memory_fixture_c(memory_fixtures::COMPARE_THEN_WRITE);
    let lazy = memory_fixture_c(memory_fixtures::LAZY_MEMORY_PREDICATE);
    let address = |source: &str, parameter: &str| {
        if source.contains(&format!("void *{parameter}")) {
            "(void *)base"
        } else {
            "base"
        }
    };
    let support = r#"
static const uint64_t base = 0x100004000ULL;
static uint32_t word, reads, writes, invalid;
uint32_t load_u32(uint64_t address) {
    invalid |= address != base;
    ++reads;
    return word;
}
void store_u32(uint64_t address, uint32_t value) {
    invalid |= address != base;
    ++writes;
    word = value;
}
"#;
    let driver = r#"
__declspec(dllexport) uint32_t func_1000(uint32_t input) {
    uint32_t guard = input & 1;
    uint32_t captured_expected = guard ? 2 : 1;
    uint32_t lazy_expected = (input & 3) == 3 ? 42 : 5;
    uint32_t result;
    word = guard ? input : ~input;
    reads = writes = invalid = 0;
    result = captured(CAPTURE_ADDRESS, input);
    if (result != captured_expected || reads != 1 || writes != 1
        || invalid || word != 3) { return ~lazy_expected; }
    word = (input & 2) ? 7 : 6;
    reads = writes = invalid = 0;
    result = lazy(guard, LAZY_ADDRESS);
    if (reads != guard || writes || invalid) { return ~lazy_expected; }
    return result;
}
"#
    .replace("CAPTURE_ADDRESS", address(&captured, "arg1"))
    .replace("LAZY_ADDRESS", address(&lazy, "arg2"));
    let source = format!(
        "{support}\n#define func_1000 captured\n{captured}\n#undef func_1000\n#define func_1000 lazy\n{lazy}\n#undef func_1000\n{driver}"
    );
    let cases: Vec<_> = (0..256u32)
        .map(|input| ([input], if input & 3 == 3 { 42 } else { 5 }))
        .collect();
    assert_win64_c_export_returns(&source, &cases);
}

fn memory_fixture_c(code: &[u8]) -> String {
    let mut image = pe_builder::PeBuilder::pe32_plus();
    let text = image.section(".text", code, pe_builder::CODE);
    let snapshot = AnalysisSnapshot::from_bytes(image.entry(text, 0).build().bytes);
    let report = render_native(
        &snapshot,
        u64::from(pe_builder::SECTION_ALIGNMENT),
        64,
        Renderer::C,
    );
    assert_eq!(
        report.dialect,
        Some(Dialect::C),
        "{:?}\n{}",
        report.warnings,
        report.source
    );
    report.source
}

#[test]
#[ignore = "requires the MSVC x64 C compiler and Windows Python"]
fn win64_c_preview_recompiles_scalar_memory_effects() {
    let scaled = memory_fixture_c(memory_fixtures::SCALED_READ_WRITE);
    let discarded = memory_fixture_c(memory_fixtures::DISCARDED_READ);
    let paired = memory_fixture_c(&[0x8b, 0x01, 0x03, 0x41, 4, 0xc3]); // mov eax,[rcx]; add eax,[rcx+4]; ret
    let wrapped = memory_fixture_c(&[0x67, 0x48, 0x8d, 0x44, 0x91, 0xf8, 0xc3]); // lea rax,[ecx+edx*4-8]; ret
    assert!(paired.contains("void *arg1"), "{paired}");
    let base = |source: &str| {
        if source.contains("void *arg1") {
            "(void *)base"
        } else {
            "base"
        }
    };
    let helpers = r#"
static const uint64_t base = 0x100004000ULL;
static unsigned char bytes[24];
static uint64_t slot;
static uint32_t count, limit, mismatch;

static uint32_t get_word(uint64_t i) {
    return (uint32_t)bytes[i] | ((uint32_t)bytes[i + 1] << 8)
        | ((uint32_t)bytes[i + 2] << 16) | ((uint32_t)bytes[i + 3] << 24);
}
static void put_word(uint64_t i, uint32_t value) {
    bytes[i] = (unsigned char)value;
    bytes[i + 1] = (unsigned char)(value >> 8);
    bytes[i + 2] = (unsigned char)(value >> 16);
    bytes[i + 3] = (unsigned char)(value >> 24);
}
static void record(uint64_t address, int write) {
    int second_word = count == 3 || (limit == 2 && count == 1);
    if (count >= limit || write != (count == 2 || count == 3)
        || address != slot + (second_word ? 4 : 0)) {
        mismatch = 1;
    }
    ++count;
}
uint32_t load_u32(uint64_t address) {
    record(address, 0);
    if (address < base || address - base > 20) { return 0; }
    return get_word(address - base);
}
void store_u32(uint64_t address, uint32_t value) {
    record(address, 1);
    if (address >= base && address - base <= 20) { put_word(address - base, value); }
}
"#;
    let driver = r#"
__declspec(dllexport) uint32_t func_1000(uint32_t input) {
    uint32_t index = input % 4;
    uint32_t offset = index * 4 + 1;
    uint32_t expected = input + input;
    uint32_t second = input ^ 0xa5a5a5a5U;
    uint32_t result;
    put_word(offset, input);
    put_word(offset + 4, ~input);
    slot = base + offset;
    count = mismatch = 0;
    limit = 5;
    result = scaled(SCALED_BASE, index);
    if (mismatch || count != limit || result != expected
        || get_word(offset) != expected || get_word(offset + 4) != input) { return ~expected; }
    slot = base;
    count = mismatch = 0;
    limit = 1;
    if (discarded(DISCARDED_BASE) != 0 || mismatch || count != limit) { return ~expected; }
    put_word(0, input);
    put_word(4, second);
    count = mismatch = 0;
    limit = 2;
    if (paired((void *)base) != input + second || mismatch || count != limit) { return ~expected; }
    if (wrapped(input, index) != (uint64_t)(uint32_t)(input + 4 * index - 8)) { return ~expected; }
    return result;
}
"#
    .replace("SCALED_BASE", base(&scaled))
    .replace("DISCARDED_BASE", base(&discarded));
    let source = format!(
        "{helpers}\n#define func_1000 scaled\n{scaled}\n#undef func_1000\n#define func_1000 discarded\n{discarded}\n#undef func_1000\n#define func_1000 paired\n{paired}\n#undef func_1000\n#define func_1000 wrapped\n{wrapped}\n#undef func_1000\n{driver}"
    );
    let cases: Vec<_> = [0u32, u32::MAX - 127]
        .into_iter()
        .flat_map(|start| {
            (0..128).map(move |index| {
                let input = start + index;
                ([input], input.wrapping_add(input))
            })
        })
        .collect();
    assert_win64_c_export_returns(&source, &cases);
}

fn assert_win64_c_returns<const N: usize>(rendered: &str, cases: &[([u32; N], u32)]) {
    assert_win64_c_export_returns(&format!("__declspec(dllexport) {rendered}"), cases);
}

fn assert_win64_c_export_returns<const N: usize>(rendered: &str, cases: &[([u32; N], u32)]) {
    let Some(cl) = corpus::require_found(msvc::MSVC_X64_CL, msvc::msvc_x64_cl()) else {
        return;
    };
    let Some(python) = env::var_os("ALETHEIA_PYTHON")
        .map(PathBuf::from)
        .or_else(|| corpus::require_tool("python"))
    else {
        return;
    };
    let scratch = msvc::new_scratch();
    let source = scratch.join("rendered_c.c");
    fs::write(&source, c_runtime::unit(rendered)).unwrap();
    let inputs: Vec<&[u32]> = cases.iter().map(|(input, _)| input.as_slice()).collect();
    let run_c = r#"
import ctypes, json, sys
function = ctypes.WinDLL(sys.argv[1]).func_1000
inputs = json.loads(sys.argv[2])
function.argtypes = [ctypes.c_uint32] * len(inputs[0])
function.restype = ctypes.c_uint32
print(json.dumps([function(*args) for args in inputs]))
"#;
    for optimization in ["/Od", "/O2"] {
        let output_dir = scratch.join(&optimization[1..]);
        fs::create_dir(&output_dir).unwrap();
        let Some(dll) = corpus::require_found(
            msvc::MSVC_X64_LINK,
            msvc::build_fixture(&cl, &source, &output_dir, optimization, false, &[], &[]),
        ) else {
            return;
        };
        let output = checked_output(
            Command::new(&python)
                .args(["-I", "-c", run_c])
                .arg(dll)
                .arg(serde_json::to_string(&inputs).unwrap()),
        );
        let returns: Vec<u32> = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(returns.len(), inputs.len());
        for ((input, expected), result) in cases.iter().zip(returns) {
            assert_eq!(result, *expected, "{optimization} {input:08x?}");
        }
        println!("{optimization}: {} C return comparisons", inputs.len());
    }
}

fn pdb_procedure_indices(
    bytes: &[u8],
    procedure: &aletheia_core::debug_types::Procedure,
    id_name: &str,
    leaf_kind: u16,
) -> (usize, u32, u32) {
    use pdb::{FallibleIterator, IdData, PDB, SymbolData};

    let mut pdb = PDB::open(std::io::Cursor::new(bytes)).unwrap();
    let ids = pdb.id_information().unwrap();
    let mut records = ids.iter();
    let (mut id_index, mut non_function) = (None, None);
    while let Some(id) = records.next().unwrap() {
        if !matches!(id.raw_kind(), 0x1601 | 0x1602) {
            non_function = Some(id.index().0);
        }
        if id.raw_kind() != leaf_kind {
            continue;
        }
        let (name, type_index) = match id.parse().unwrap() {
            IdData::Function(data) => (data.name, data.function_type.0),
            IdData::MemberFunction(data) => (data.name, data.function_type.0),
            _ => unreachable!(),
        };
        if name.as_bytes() == id_name.as_bytes() && type_index == procedure.type_index {
            assert!(id_index.replace(id.index().0).is_none());
        }
    }
    let id_index = id_index.expect("known procedure's IPI record");
    let non_function = non_function.expect("non-function IPI record");
    let map = pdb.address_map().unwrap();
    let dbi = pdb.debug_information().unwrap();
    let mut modules = dbi.modules().unwrap();
    while let Some(module) = modules.next().unwrap() {
        let Some(info) = pdb.module_info(&module).unwrap() else {
            continue;
        };
        let mut symbols = info.symbols().unwrap();
        while let Some(symbol) = symbols.next().unwrap() {
            if !matches!(symbol.raw_kind(), 0x110f | 0x1110) {
                continue;
            }
            let SymbolData::Procedure(data) = symbol.parse().unwrap() else {
                continue;
            };
            if data.offset.to_rva(&map).map(|rva| rva.0) != Some(procedure.rva) {
                continue;
            }
            assert_eq!(data.type_index.0, procedure.type_index);
            let record = symbol.raw_bytes();
            let mut offsets = bytes
                .windows(record.len())
                .enumerate()
                .filter_map(|(offset, candidate)| (candidate == record).then_some(offset));
            let start = offsets.next().expect("procedure symbol in fixture bytes");
            assert!(offsets.next().is_none());
            return (start, id_index, non_function);
        }
    }
    panic!("fixture has no matching procedure symbol");
}

fn pdb_with_procedure_id(bytes: &[u8], offset: usize, kind: u16, id: u32) -> Vec<u8> {
    let mut variant = bytes.to_vec();
    variant[offset..offset + 2].copy_from_slice(&kind.to_le_bytes());
    let reference = offset + 2 + 24; // Kind, then six 32-bit fields before the type reference.
    variant[reference..reference + 4].copy_from_slice(&id.to_le_bytes());
    variant
}

#[test]
#[ignore = "requires the MSVC x64 C++ compiler and linker"]
fn pdb_inline_ranges_preserve_nested_scopes_and_valid_direct_lines() {
    use aletheia_core::cancellation::Cancellation;
    use pdb::{FallibleIterator, PDB, SymbolIndex};

    let compiler = msvc_x64_cl();
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ir_pdb_inline.cpp");
    let scratch = new_scratch();
    let dll = build_fixture(&compiler, &source, &scratch, "/O2", true, &[], &[]);
    let image = AnalysisSnapshot::from_bytes(fs::read(&dll).unwrap());
    let pdb_bytes = fs::read(dll.with_extension("pdb")).unwrap();
    let exports = image
        .pe_metadata(Cancellation::NEVER)
        .unwrap()
        .exports
        .unwrap();
    let entry = |name: &str| {
        u64::from(
            exports
                .entries
                .iter()
                .find(|entry| entry.names.iter().any(|export| export.text == name))
                .unwrap()
                .target_rva,
        )
    };
    let rva = entry("with_inlining");
    let report = image.debug_types(rva, &pdb_bytes).unwrap();
    let source = report.source_lines.unwrap();
    assert!(source.warning.is_none(), "{:?}", source.warning);
    assert!(!source.truncated);
    assert!(!source.locations.is_empty());
    assert!(
        source
            .locations
            .iter()
            .all(|line| line.path.ends_with("ir_pdb_inline.cpp"))
    );
    assert_eq!(source.inline_sites.len(), 3);
    let outer = source
        .inline_sites
        .iter()
        .find(|site| site.name.as_deref() == Some("inline_outer"))
        .unwrap();
    let leaf = source
        .inline_sites
        .iter()
        .find(|site| site.parent_site == Some(outer.symbol_index))
        .unwrap();
    assert_eq!(leaf.name.as_deref(), Some("inline_leaf"));
    assert!(
        source
            .inline_sites
            .iter()
            .any(|site| site.inlinee_id == leaf.inlinee_id && site.parent_site.is_none())
    );
    let end = report.procedure.rva + report.procedure.byte_size;
    let disassembly = image.disassemble_function(rva, 120).unwrap();
    let begin_va = disassembly.instructions[0].address;
    for site in &source.inline_sites {
        assert!(!site.locations.is_empty());
        for line in &site.locations {
            assert!(line.source.path.ends_with("ir_pdb_inline.h"));
            assert!(line.source.checksum.is_some());
            assert!(
                report.procedure.rva <= line.source.rva
                    && line.source.rva < line.end_rva
                    && line.end_rva <= end
            );
            let va = begin_va + u64::from(line.source.rva - report.procedure.rva);
            assert!(
                disassembly
                    .instructions
                    .iter()
                    .any(|instruction| instruction.address == va)
            );
        }
    }
    assert!(
        leaf.locations
            .iter()
            .any(|line| line.source.line_start == 2)
    );
    assert!(
        outer
            .locations
            .iter()
            .any(|line| line.source.line_start == 9)
    );
    let plain = image
        .debug_types(entry("without_inlining"), &pdb_bytes)
        .unwrap()
        .source_lines
        .unwrap();
    assert!(plain.warning.is_none());
    assert!(!plain.locations.is_empty());
    assert!(plain.inline_sites.is_empty());

    const CELL: u64 = 0x9000;
    for (name, inlined) in [("with_inlining", true), ("without_inlining", false)] {
        let ir = image.lift_ir(entry(name), 120).unwrap();
        let ast = leaf_ast(&image, &ir);
        for seed in 0..64_u32 {
            let initial = seed.wrapping_mul(0x9e37_79b9);
            let value = !initial.rotate_left(11);
            let result = compare_leaf(&ast, &ir, 64, || {
                let mut machine = Machine::default();
                machine
                    .map_memory(0x8000, 0x30_0000u64.to_le_bytes().to_vec(), false)
                    .unwrap();
                machine
                    .map_memory(CELL, initial.to_le_bytes().to_vec(), true)
                    .unwrap();
                machine.set_register(Gpr::Rsp, 0x8000);
                machine.set_register(Gpr::Rcx, CELL);
                machine.set_register(Gpr::Rdx, u64::from(value));
                machine
            })
            .unwrap();
            let (returned, stored) = if inlined {
                let updated = initial.wrapping_add(value ^ 3);
                (
                    initial.wrapping_add(updated) ^ updated,
                    updated.wrapping_add(value.wrapping_add(2)),
                )
            } else {
                (initial.wrapping_add(1), initial)
            };
            assert_eq!(result.machine.register(Gpr::Rax), u64::from(returned));
            assert_eq!(
                result.machine.read_memory(CELL, Width::W32),
                Ok(u64::from(stored))
            );
        }
        println!("{name}: 64 PDB-backed AST and IR comparisons");
    }

    let (offset, id, non_function) =
        pdb_procedure_indices(&pdb_bytes, &report.procedure, "with_inlining", 0x1601);
    for (kind, reference) in [(0x1147, id), (0x1110, id | 0x8000_0000)] {
        let bytes = pdb_with_procedure_id(&pdb_bytes, offset, kind, reference);
        let resolved = image.debug_types(rva, &bytes).unwrap();
        assert_eq!(resolved.procedure.id_index, Some(id));
        assert_eq!(resolved.procedure.type_index, report.procedure.type_index);
        assert_eq!(resolved.arguments, report.arguments);
        assert_eq!(resolved.source_lines.unwrap(), source);
    }
    for reference in [non_function, 0x7fff_ffff] {
        let bytes = pdb_with_procedure_id(&pdb_bytes, offset, 0x1147, reference);
        assert!(matches!(
            image.debug_types(rva, &bytes),
            Err(aletheia_core::debug_types::Error::Types)
        ));
    }

    // Corrupt the selected scope's first annotation while keeping the PDB
    // identity and direct C13 contribution intact.
    let mut pdb = PDB::open(std::io::Cursor::new(&pdb_bytes)).unwrap();
    let dbi = pdb.debug_information().unwrap();
    let module = dbi.modules().unwrap().next().unwrap().unwrap();
    let info = pdb.module_info(&module).unwrap().unwrap();
    let site = info
        .symbols_at(SymbolIndex(outer.symbol_index))
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    assert_eq!(site.raw_kind(), 0x114d);
    let record = site.raw_bytes();
    let matches: Vec<_> = pdb_bytes
        .windows(record.len())
        .enumerate()
        .filter_map(|(start, bytes)| (bytes == record).then_some(start))
        .collect();
    let [start] = matches.as_slice() else {
        panic!("{matches:?}")
    };
    let annotations = start + 2 + 12;
    for invalid in [[0x7f, 0], [3, 0x7f]] {
        let mut damaged = pdb_bytes.clone();
        damaged[annotations..annotations + invalid.len()].copy_from_slice(&invalid);
        let result = image
            .debug_types(rva, &damaged)
            .unwrap()
            .source_lines
            .unwrap();
        assert!(result.warning.is_some());
        assert!(result.inline_sites.is_empty());
        assert_eq!(result.locations, source.locations);
    }
}

#[test]
#[ignore = "requires the MSVC x64 C++ compiler and linker"]
fn pdb_member_function_layouts_respect_the_implicit_receiver_and_return_abi() {
    use aletheia_core::cancellation::Cancellation;
    use aletheia_core::cli::report::{Request, analyze_path};

    let compiler = msvc_x64_cl();
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ir_member_record.cpp");
    let scratch = new_scratch();
    let dll = build_fixture(&compiler, &source, &scratch, "/O2", true, &[], &[]);
    let image = AnalysisSnapshot::from_bytes(fs::read(&dll).unwrap());
    let pdb = fs::read(dll.with_extension("pdb")).unwrap();
    let exports = image
        .pe_metadata(Cancellation::NEVER)
        .unwrap()
        .exports
        .unwrap();
    let report = |name: &str| {
        let rva = exports
            .entries
            .iter()
            .find(|entry| {
                entry
                    .names
                    .iter()
                    .any(|export| export.text.starts_with(name))
            })
            .unwrap()
            .target_rva;
        let mut report = image.debug_types(u64::from(rva), &pdb).unwrap();
        report.corroborate(&image.analyze_ir(u64::from(rva), 180).unwrap().frame);
        report
    };

    let update = report("?update@counter@@");
    let (offset, id, _) = pdb_procedure_indices(&pdb, &update.procedure, "update", 0x1602);
    let variant = pdb_with_procedure_id(&pdb, offset, 0x1146, id);
    let update_rva = u64::from(update.procedure.rva);
    let mut resolved = image.debug_types(update_rva, &variant).unwrap();
    resolved.corroborate(&image.analyze_ir(update_rva, 180).unwrap().frame);
    assert_eq!(resolved.procedure.id_index, Some(id));
    assert_eq!(resolved.procedure.type_index, update.procedure.type_index);
    assert_eq!(resolved.arguments, update.arguments);
    assert_eq!(resolved.source_lines, update.source_lines);
    let [receiver, explicit] = update.arguments.as_slice() else {
        panic!("expected a receiver and compound argument: {update:?}");
    };
    assert_eq!((receiver.position, receiver.abi_position), (0, Some(1)));
    assert_eq!((explicit.position, explicit.abi_position), (1, Some(2)));
    let declared_lines = update.source_lines.as_ref().unwrap();
    assert_eq!(declared_lines.warning, None);
    assert!(!declared_lines.truncated);
    assert_eq!(declared_lines.skipped, 0);
    let assignment_line = fs::read_to_string(&source)
        .unwrap()
        .lines()
        .position(|line| line.trim() == "count = next;")
        .unwrap() as u32
        + 1;
    let count_write = receiver.layout.fields[0]
        .observed_accesses
        .iter()
        .find(|access| access.kind == aletheia_core::ir::frame::AccessKind::Write)
        .unwrap();
    let assignment_rva = (count_write.source.va - image.pe.image_base) as u32;
    assert!(
        declared_lines.locations.iter().any(|line| {
            line.line_start == assignment_line
                && line.rva == assignment_rva
                && Path::new(&line.path).ends_with("ir_member_record.cpp")
        }),
        "{declared_lines:?}"
    );
    for (argument, name, members) in [
        (receiver, "counter", ["count", "mask"]),
        (explicit, "input", ["first", "second"]),
    ] {
        let layout = &argument.layout;
        assert!(argument.by_pointer && layout.complete, "{layout:?}");
        assert_eq!((layout.name.as_str(), layout.byte_size), (name, 8));
        for ((field, member), offset) in layout.fields.iter().zip(members).zip([0, 4]) {
            assert_eq!((field.name.as_str(), field.offset), (member, offset));
            assert_eq!(field.byte_size, Some(4));
            assert!(!field.observed_accesses.is_empty(), "{field:?}");
        }
        assert_eq!(layout.fields.len(), 2);
    }

    let static_sum = report("?sum@counter@@");
    let [static_argument] = static_sum.arguments.as_slice() else {
        panic!("expected one argument for a static method: {static_sum:?}");
    };
    assert_eq!(
        (static_argument.position, static_argument.abi_position),
        (1, Some(1))
    );
    assert!(
        static_argument
            .layout
            .fields
            .iter()
            .all(|field| !field.observed_accesses.is_empty())
    );

    let aggregate = report("?aggregate@counter@@");
    assert_eq!(aggregate.arguments.len(), 2);
    for argument in &aggregate.arguments {
        assert!(argument.layout.complete && argument.abi_position.is_none());
        assert!(
            argument
                .layout
                .fields
                .iter()
                .all(|field| field.observed_accesses.is_empty())
        );
    }

    let evidence = |file: &Path, address: u64, symbols: bool, include_ast: bool| {
        let output = analyze_path(
            file,
            &Request {
                count: 180,
                address,
                ast: include_ast,
                pdb: symbols.then(|| file.with_extension("pdb")),
                ..Request::default()
            },
        );
        assert!(output.errors.is_empty(), "{:?}", output.errors);
        output.decompiled.unwrap()
    };
    let named = evidence(&dll, update_rva, true, true);
    let default_named = evidence(&dll, update_rva, true, false);
    assert_eq!(default_named.source, named.source);
    assert_eq!(default_named.source_locations, named.source_locations);
    let named_ast = named.ast.as_ref().unwrap();
    let this = &named_ast.variables[named_ast.signature.parameters[0].0 as usize];
    assert_eq!(this.name, "this");
    assert_eq!(this.anchor, Some(ast::VarAnchor::Argument { position: 1 }));
    assert_eq!(this.width, Some(Width::W64));
    assert_eq!(
        this.ty.as_ref().unwrap().display.as_deref(),
        Some("struct counter *")
    );
    let lines: Vec<_> = named.source.lines().collect();
    assert!(named.source.contains("this->mask"), "{}", named.source);
    assert!(
        named.source_locations.iter().any(|location| {
            location.address == count_write.source.va
                && lines[location.line - 1]
                    .trim_start()
                    .starts_with("this->count =")
        }),
        "{}",
        named.source
    );
    let without_symbols = evidence(&dll, update_rva, false, true);
    let unmodeled_receiver = [
        without_symbols,
        evidence(&dll, u64::from(static_sum.procedure.rva), true, true),
        evidence(&dll, u64::from(aggregate.procedure.rva), true, true),
    ];
    for result in unmodeled_receiver {
        assert!(!result.source.contains("this->"), "{}", result.source);
        assert!(
            result
                .ast
                .unwrap()
                .variables
                .iter()
                .all(|var| var.name != "this")
        );
    }

    let debug_dir = scratch.join("Od");
    fs::create_dir(&debug_dir).unwrap();
    let debug_dll = build_fixture(&compiler, &source, &debug_dir, "/Od", true, &[], &[]);
    let debug_image = AnalysisSnapshot::from_bytes(fs::read(&debug_dll).unwrap());
    let debug_rva = debug_image
        .pe_metadata(Cancellation::NEVER)
        .unwrap()
        .exports
        .unwrap()
        .entries
        .iter()
        .find(|entry| {
            entry
                .names
                .iter()
                .any(|name| name.text.starts_with("?update@counter@@"))
        })
        .unwrap()
        .target_rva;
    let debug_named = evidence(&debug_dll, u64::from(debug_rva), true, true);
    assert!(
        debug_named.source.contains("this->count") && debug_named.source.contains("this->mask"),
        "{}",
        debug_named.source
    );

    const RECEIVER: u64 = 0x9000;
    const INPUT: u64 = 0xa000;
    const RETURN_BUFFER: u64 = 0xb000;
    let [update_ir, sum_ir, aggregate_ir] = [
        update_rva,
        u64::from(static_sum.procedure.rva),
        u64::from(aggregate.procedure.rva),
    ]
    .map(|entry| image.lift_ir(entry, 180).unwrap());
    let [sum_ast, aggregate_ast] = [&sum_ir, &aggregate_ir].map(|ir| leaf_ast(&image, ir));
    for seed in 0..64_u32 {
        let count = seed.wrapping_mul(0x9e37_79b9);
        let mask = !count.rotate_left(9);
        let first = count.rotate_right(12);
        let second = !mask.rotate_left(5);
        let state = |rcx, rdx, r8| {
            let mut machine = Machine::default();
            machine
                .map_memory(0x8000, 0x30_0000u64.to_le_bytes().to_vec(), false)
                .unwrap();
            let record = |fields: [u32; 2]| fields.into_iter().flat_map(u32::to_le_bytes).collect();
            machine
                .map_memory(RECEIVER, record([count, mask]), true)
                .unwrap();
            machine
                .map_memory(INPUT, record([first, second]), false)
                .unwrap();
            machine
                .map_memory(RETURN_BUFFER, vec![0xa5; 16], true)
                .unwrap();
            machine.set_register(Gpr::Rsp, 0x8000);
            machine.set_register(Gpr::Rcx, rcx);
            machine.set_register(Gpr::Rdx, rdx);
            machine.set_register(Gpr::R8, r8);
            machine
        };
        let update = compare_leaf(&named, &update_ir, 64, || state(RECEIVER, INPUT, 0))
            .unwrap()
            .machine;
        let next = count.wrapping_add(first) ^ mask;
        assert_eq!(
            update.register(Gpr::Rax),
            u64::from(next.wrapping_add(second))
        );
        assert_eq!(
            update.read_memory(RECEIVER, Width::W32),
            Ok(u64::from(next))
        );

        let sum = compare_leaf(&sum_ast, &sum_ir, 64, || state(INPUT, 0, 0)).unwrap();
        assert_eq!(
            sum.machine.register(Gpr::Rax),
            u64::from(first.wrapping_add(second))
        );

        let aggregate = compare_leaf(&aggregate_ast, &aggregate_ir, 64, || {
            state(RECEIVER, RETURN_BUFFER, INPUT)
        })
        .unwrap()
        .machine;
        assert_eq!(aggregate.register(Gpr::Rax), RETURN_BUFFER);
        assert_eq!(
            aggregate.read_memory(RETURN_BUFFER, Width::W64),
            Ok(u64::from(count.wrapping_add(first)))
        );
        assert_eq!(
            aggregate.read_memory(RETURN_BUFFER + 8, Width::W64),
            Ok(u64::from(mask.wrapping_add(second)))
        );
    }
    println!("member exports: 192 PDB-backed AST and IR comparisons");
}

#[test]
#[ignore = "requires the MSVC x64 C compiler and Windows Python"]
fn win64_integer_ir_matches_msvc_od_and_o2() {
    use aletheia_core::cancellation::Cancellation;
    use aletheia_core::decompile::eval;
    let compiler = msvc_x64_cl();
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ir_integer.c");
    let scratch = new_scratch();

    let inputs: Vec<_> = [i32::MIN, -4, -1, 0, 1, 7, i32::MAX]
        .into_iter()
        .flat_map(|value| [0_u32, 1, 2, 3, 7, 17].map(|count| (value, count)))
        .chain((0..64_u32).map(|seed| {
            let mixed = seed.wrapping_mul(0x9e37_79b9).rotate_left(13);
            (mixed as i32, mixed.rotate_left(7) % 20)
        }))
        .collect();
    let python = env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into());
    let request = serde_json::to_string(&inputs).unwrap();
    let observe = |dll: &Path| -> Vec<(u32, [u32; 3])> {
        let output = checked_output(
            Command::new(&python)
                .args(["-I", "-c", NATIVE_REFERENCE])
                .arg(dll)
                .arg(&request),
        );
        let observations: Vec<_> = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(observations.len(), inputs.len());
        observations
    };
    for optimization in ["/Od", "/O2"] {
        let directory = scratch.join(&optimization[1..]);
        fs::create_dir(&directory).unwrap();
        let fixture = build(&compiler, &source, &directory, optimization);
        let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
        assert!(snapshot.pe.ok, "{:?}", snapshot.pe.error);
        let exports: Vec<_> = snapshot
            .function_catalog
            .candidates
            .iter()
            .filter(|candidate| candidate.sources.contains(&FunctionSource::Export))
            .collect();
        assert_eq!(exports.len(), 1);
        let analysis = snapshot.analyze_ir(u64::from(exports[0].rva), 500).unwrap();
        let function = analysis.ir;
        let evidence = snapshot
            .decompile_with_renderer(
                u64::from(exports[0].rva),
                500,
                Default::default(),
                Renderer::Ast,
                Cancellation::NEVER,
            )
            .unwrap();
        let ast = evidence.ast.as_ref().unwrap();
        let pseudocode = snapshot.decompile(u64::from(exports[0].rva), 500).unwrap();
        assert!(
            pseudocode.source.starts_with("uint32_t func_"),
            "{optimization}: {}",
            pseudocode.source
        );
        assert!(pseudocode.source.contains("} else {"));
        assert!(pseudocode.source.contains("while ("));
        assert!(pseudocode.source.contains("stack32("));
        assert!(pseudocode.source.contains("return eax;"));
        assert!(ast::check::validate(ast, Some(&function)).is_empty());
        assert!(!analysis.frame.partial, "{:?}", analysis.frame.warnings);
        assert_eq!(
            analysis
                .frame
                .arguments
                .iter()
                .map(|arg| (arg.position, arg.register))
                .collect::<Vec<_>>(),
            [(1, Gpr::Rcx), (2, Gpr::Rdx), (3, Gpr::R8)]
        );
        assert!(
            analysis
                .frame
                .stack_slots
                .iter()
                .any(|slot| slot.width == Some(Width::W32)
                    && matches!(
                        slot.region,
                        StackRegion::Local | StackRegion::RegisterHome { .. }
                    ))
        );
        assert!(matches!(
            analysis.frame.unwind,
            UnwindReport::Matched { .. } | UnwindReport::NoRecord
        ));
        assert!(
            !function
                .instructions
                .iter()
                .any(|instruction| matches!(&instruction.operation, Operation::Unknown { .. })),
            "{optimization} has unsupported instructions: {:#?}",
            function
                .instructions
                .iter()
                .filter(|instruction| matches!(&instruction.operation, Operation::Unknown { .. }))
                .collect::<Vec<_>>()
        );

        let native = observe(&fixture);
        check_fixture_c(
            &snapshot,
            u64::from(exports[0].rva),
            "integer_branch_loop",
            &native,
            observe,
        );
        for ((value, count), (native_return, native_memory)) in inputs.iter().copied().zip(native) {
            const STACK_RSP: u64 = 0x10_1008;
            const EVIDENCE: u64 = 0x20_0000;
            const CALLER_RETURN: u64 = 0x31_0000;
            let state = || {
                let mut machine = Machine::default().with_memory_write_trace();
                let mut stack = vec![0; 0x2000];
                stack[0x1008..0x1010].copy_from_slice(&CALLER_RETURN.to_le_bytes());
                machine.map_memory(0x10_0000, stack, true).unwrap();
                machine.map_memory(EVIDENCE, vec![0; 12], true).unwrap();
                machine.set_register(Gpr::Rsp, STACK_RSP);
                machine.set_register(Gpr::Rcx, u64::from(value as u32));
                machine.set_register(Gpr::Rdx, u64::from(count));
                machine.set_register(Gpr::R8, EVIDENCE);
                machine
            };
            let result = state()
                .run(&function, 2_000)
                .unwrap_or_else(|error| panic!("{optimization} input ({value}, {count}): {error}"));
            let interpreted =
                eval::run(ast, state(), 4096, Cancellation::NEVER).unwrap_or_else(|error| {
                    panic!(
                        "{optimization} input ({value}, {count}): {error}\n{}",
                        evidence.source
                    )
                });
            assert_eq!(interpreted.return_value, Some(u64::from(native_return)));
            assert_same_integer_state(&interpreted, &result);
            let modeled_memory = [0, 4, 8].map(|offset| {
                result
                    .machine
                    .read_memory(EVIDENCE + offset, Width::W32)
                    .unwrap() as u32
            });
            assert_eq!(
                result.machine.register(Gpr::Rax) as u32,
                native_return,
                "{optimization} input ({value}, {count})"
            );
            assert_eq!(
                modeled_memory, native_memory,
                "{optimization} input ({value}, {count})"
            );
            assert_eq!(result.return_address, CALLER_RETURN);
            assert_eq!(result.machine.register(Gpr::Rsp), STACK_RSP + 8);
            assert_eq!(
                modeled_memory[0],
                if value < 0 { 1 } else { 2 } + if count > 2 { 4 } else { 0 }
            );
            assert_eq!(modeled_memory[1], count);
            let [signed_branch, unsigned_branch, ..] = result.branches.as_slice() else {
                panic!("{optimization} did not record the two fixture branches");
            };
            let condition_at = |address| {
                function
                    .instructions
                    .iter()
                    .find_map(|instruction| match instruction.operation {
                        Operation::Branch { condition, .. } if instruction.source.va == address => {
                            Some(condition)
                        }
                        _ => None,
                    })
                    .unwrap()
            };
            let native_negative_path = native_memory[0] & 3 == 1;
            let native_large_count_path = native_memory[0] & 4 != 0;
            let signed_taken = match condition_at(signed_branch.source_va) {
                Condition::Sign | Condition::Less => native_negative_path,
                Condition::NoSign | Condition::GreaterOrEqual => !native_negative_path,
                other => panic!("unexpected signed fixture predicate {other:?}"),
            };
            let unsigned_taken = match condition_at(unsigned_branch.source_va) {
                Condition::Above => native_large_count_path,
                Condition::BelowOrEqual => !native_large_count_path,
                other => panic!("unexpected unsigned fixture predicate {other:?}"),
            };
            assert_eq!(signed_branch.taken, signed_taken);
            assert_eq!(unsigned_branch.taken, unsigned_taken);
        }
        println!(
            "{optimization}: {} native comparisons at RVA {:#x}",
            inputs.len(),
            exports[0].rva
        );
    }
}

#[test]
#[ignore = "requires the MSVC x64 C compiler and Windows Python"]
fn win64_switch_matches_msvc_for_all_cases_and_default() {
    const STACK_BASE: u64 = 0x10_0000;
    const STACK_RSP: u64 = STACK_BASE + 8;
    const OUTPUT: u64 = 0x20_0000;
    const CALLER_RETURN: u64 = 0x31_0000;

    let compiler = msvc_x64_cl();
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ir_switch.c");
    let fixture = build(&compiler, &source, &new_scratch(), "/O2");
    let raw = fs::read(&fixture).unwrap();
    let snapshot = AnalysisSnapshot::from_bytes(raw.clone());
    let export = snapshot
        .function_catalog
        .candidates
        .iter()
        .find(|candidate| candidate.sources.contains(&FunctionSource::Export))
        .unwrap();
    let ir = snapshot.lift_ir(u64::from(export.rva), 500).unwrap();
    let [table] = ir.jump_tables.as_slice() else {
        panic!("expected one MSVC code jump table")
    };
    assert_eq!(table.cases.len(), 8);
    let ast = leaf_ast(&snapshot, &ir);
    let decoded = snapshot.decompile(u64::from(export.rva), 500).unwrap();
    assert!(decoded.source.contains("switch (index_"));
    assert_eq!(decoded.control_flow.unwrap().gotos, 0);
    let source_line = |va| {
        decoded
            .source_locations
            .iter()
            .find(|site| site.address == va)
            .unwrap()
            .line
    };
    let guard = source_line(table.guard_va.unwrap());
    let default = source_line(table.default_va.unwrap());
    assert!(guard < source_line(table.dispatch_va) && source_line(table.dispatch_va) < default);
    assert!(
        decoded
            .source
            .lines()
            .nth(guard - 1)
            .unwrap()
            .trim_start()
            .starts_with("const bool in_range_")
    );
    assert!(decoded.source.contains("return eax;"));
    let entries = table
        .cases
        .iter()
        .flat_map(|case| {
            let original = &raw[case.file_offset..case.file_offset + case.bytes.len()];
            assert_eq!(original, case.bytes);
            original.iter().copied()
        })
        .collect::<Vec<_>>();

    let inputs: Vec<_> = (0..=9)
        .chain([u32::MAX])
        .flat_map(|selector| [0, 1, 0x8000_0000, u32::MAX].map(|initial| (selector, initial)))
        .collect();
    let native = replay_switch_c(
        &snapshot,
        u64::from(export.rva),
        &fixture,
        "integer_switch",
        &inputs,
    );
    assert_eq!(native.len(), inputs.len());
    let prepare = |selector: u32, initial: u32, entries: Vec<u8>| {
        let mut model = Machine::default();
        let mut frame = vec![0; 0x40];
        frame[8..16].copy_from_slice(&CALLER_RETURN.to_le_bytes());
        model.map_memory(STACK_BASE, frame, true).unwrap();
        model
            .map_memory(OUTPUT, initial.to_le_bytes().to_vec(), true)
            .unwrap();
        model.map_memory(table.table_va, entries, false).unwrap();
        model.set_register(Gpr::Rsp, STACK_RSP);
        model.set_register(Gpr::Rcx, 0x1234_5678_0000_0000 | u64::from(selector));
        model.set_register(Gpr::Rdx, OUTPUT);
        model
    };
    for ((selector, initial), (native_return, native_memory)) in inputs.iter().copied().zip(native)
    {
        let result = compare_leaf(&ast, &ir, 100, || {
            prepare(selector, initial, entries.clone())
        })
        .unwrap_or_else(|error| panic!("selector {selector}, input {initial}: {error}"));
        assert_eq!(result.machine.register(Gpr::Rax) as u32, native_return);
        assert_eq!(
            result.machine.read_memory(OUTPUT, Width::W32).unwrap() as u32,
            native_memory
        );
        if let Some(case) = table.cases.get(selector as usize) {
            assert_eq!(result.switches.len(), 1);
            assert_eq!(result.switches[0].case_index, selector);
            assert_eq!(result.switches[0].target_va, case.target_va);
        } else {
            assert!(result.switches.is_empty());
            assert!(
                result
                    .branches
                    .iter()
                    .any(|branch| branch.taken && Some(branch.next_va) == table.default_va)
            );
        }
    }
    let mut changed = entries;
    let other_case = &table.cases[1];
    changed[..other_case.bytes.len()].copy_from_slice(&other_case.bytes);
    assert!(
        matches!(compare_leaf(&ast, &ir, 100, || prepare(0, 0, changed.clone())),
            Err(EvalError::UnverifiedSwitchTarget { target_va, .. })
        if target_va == other_case.target_va)
    );
    println!(
        "/O2 switch: {} native comparisons across all cases and bounds",
        inputs.len()
    );
}

#[test]
#[ignore = "requires the MSVC x64 assembler and Windows Python"]
fn win64_short_circuit_matches_masm() {
    use aletheia_core::cancellation::Cancellation;

    let names = ["short_and", "short_or", "short_memory"];
    let fixture = build_masm_fixture("ir_short_circuit", &names, &new_scratch());
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
    let exports = snapshot
        .pe_metadata(Cancellation::NEVER)
        .unwrap()
        .exports
        .unwrap();
    let inputs: Vec<(u32, u32)> = [0, 1, 2, 3, 4, 7, 0x8000_0000, u32::MAX]
        .into_iter()
        .flat_map(|left| [0, 1, 6, 7, 8, u32::MAX].map(|right| (left, right)))
        .collect();
    let python = env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into());
    let native_reference = r#"
import ctypes, json, sys
name = sys.argv[2]
function = getattr(ctypes.WinDLL(sys.argv[1]), name)
is_memory = name == "short_memory"
function.argtypes = [ctypes.c_uint32, ctypes.c_uint64 if is_memory else ctypes.c_uint32]
function.restype = ctypes.c_uint32
results = []
for left, right in json.loads(sys.argv[3]):
    value = ctypes.c_uint32(right)
    rhs = (ctypes.addressof(value) if left else 0) if is_memory else right
    results.append(function(left, rhs))
print(json.dumps(results))
"#;
    let request = serde_json::to_string(&inputs).unwrap();
    for (name, token) in [
        ("short_and", "&&"),
        ("short_or", "||"),
        ("short_memory", "&&"),
    ] {
        let entry = u64::from(
            exports
                .entries
                .iter()
                .find(|entry| entry.names.iter().any(|export| export.text == name))
                .unwrap()
                .target_rva,
        );
        let ir = snapshot.lift_ir(entry, 100).unwrap();
        let ast = leaf_ast(&snapshot, &ir);
        let view = snapshot.decompile(entry, 100).unwrap();
        assert!(
            view.source.contains(&format!("{token} (flags = cmp32(")),
            "{name}\n{}",
            view.source
        );
        assert_eq!(
            view.control_flow.unwrap().gotos,
            0,
            "{name}\n{}",
            view.source
        );
        assert_eq!(view.source_locations.len(), ir.instructions.len());
        if name == "short_memory" {
            assert_eq!(view.source.matches("mem32(").count(), 1);
        }
        let observe = |dll: &Path| -> Vec<u32> {
            let native = checked_output(
                Command::new(&python)
                    .args(["-I", "-c", native_reference])
                    .arg(dll)
                    .args([name, &request]),
            );
            serde_json::from_slice(&native.stdout).unwrap()
        };
        let expected = observe(&fixture);
        assert_eq!(expected.len(), inputs.len());
        check_fixture_c(&snapshot, entry, name, &expected, observe);
        for ((left, right), expected) in inputs.iter().copied().zip(expected) {
            let state = || {
                let mut machine = Machine::default();
                machine
                    .map_memory(0x8000, 0x30_0000u64.to_le_bytes().to_vec(), false)
                    .unwrap();
                machine.set_register(Gpr::Rsp, 0x8000);
                machine.set_register(Gpr::Rcx, u64::from(left));
                let rhs = if name != "short_memory" {
                    u64::from(right)
                } else if left == 0 {
                    0
                } else {
                    machine
                        .map_memory(0x9000, right.to_le_bytes().to_vec(), false)
                        .unwrap();
                    0x9000
                };
                machine.set_register(Gpr::Rdx, rhs);
                machine
            };
            let result = compare_leaf(&ast, &ir, 64, state).unwrap();
            assert_eq!(
                result.machine.register(Gpr::Rax),
                u64::from(expected),
                "{name}({left}, {right})"
            );
        }
        println!("{name}: {} MASM comparisons", inputs.len());
    }
}

#[test]
#[ignore = "requires the MSVC x64 assembler and Windows Python"]
fn win64_loop_controls_match_masm() {
    use aletheia_core::cancellation::Cancellation;

    let exports = ["pretest_controls", "posttest_controls", "stepped_break"];
    let fixture = build_masm_fixture("ir_loop_controls", &exports, &new_scratch());
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
    let metadata = snapshot
        .pe_metadata(Cancellation::NEVER)
        .unwrap()
        .exports
        .unwrap();
    let inputs: Vec<(u32, u32)> = (0..=16)
        .flat_map(|count| (0..=17).map(move |stop| (count, stop)))
        .collect();
    let python = env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into());
    let native_reference = r#"
import ctypes, json, sys
function = getattr(ctypes.WinDLL(sys.argv[1]), sys.argv[2])
function.argtypes = [ctypes.c_uint32, ctypes.c_uint32]
function.restype = ctypes.c_uint32
print(json.dumps([function(*args) for args in json.loads(sys.argv[3])]))
"#;
    let request = serde_json::to_string(&inputs).unwrap();
    for (name, shape, break_count, continue_count) in [
        ("pretest_controls", "while (true) {", 2, 1),
        ("posttest_controls", "do {", 1, 1),
        ("stepped_break", "while (true) {", 1, 0),
    ] {
        let entry = u64::from(
            metadata
                .entries
                .iter()
                .find(|entry| entry.names.iter().any(|export| export.text == name))
                .unwrap()
                .target_rva,
        );
        let ir = snapshot.lift_ir(entry, 100).unwrap();
        let ast = leaf_ast(&snapshot, &ir);
        let output = snapshot.decompile(entry, 100).unwrap();
        assert!(output.source.contains(shape), "{name}\n{}", output.source);
        assert_eq!(
            output.source.matches("break;").count(),
            break_count,
            "{name}\n{}",
            output.source
        );
        assert_eq!(
            output.source.matches("continue;").count(),
            continue_count,
            "{name}\n{}",
            output.source
        );
        assert_eq!(
            output.control_flow.unwrap().gotos,
            0,
            "{name}\n{}",
            output.source
        );
        assert!(ast::check::validate(ast.ast.as_ref().unwrap(), Some(&ir)).is_empty());
        let observe = |dll: &Path| -> Vec<u32> {
            let native = checked_output(
                Command::new(&python)
                    .args(["-I", "-c", native_reference])
                    .arg(dll)
                    .args([name, &request]),
            );
            serde_json::from_slice(&native.stdout).unwrap()
        };
        let expected = observe(&fixture);
        assert_eq!(inputs.len(), expected.len());
        check_fixture_c(&snapshot, entry, name, &expected, observe);
        for ((count, stop), expected) in inputs.iter().copied().zip(expected) {
            let state = || {
                let mut machine = Machine::default();
                machine
                    .map_memory(0x8000, 0x30_0000u64.to_le_bytes().to_vec(), false)
                    .unwrap();
                machine.set_register(Gpr::Rsp, 0x8000);
                machine.set_register(Gpr::Rcx, u64::from(count));
                machine.set_register(Gpr::Rdx, u64::from(stop));
                machine
            };
            let result = compare_leaf(&ast, &ir, 256, state).unwrap();
            assert_eq!(
                result.machine.register(Gpr::Rax),
                u64::from(expected),
                "{name}({count}, {stop})"
            );
        }
        println!("{name}: {} MASM comparisons", inputs.len());
    }
}

#[test]
#[ignore = "requires the MSVC x64 assembler and Windows Python"]
fn win64_repeated_byte_effects_match_masm() {
    use aletheia_core::cancellation::Cancellation;

    let names = [
        "rep_copy_forward",
        "rep_copy_backward",
        "rep_fill_forward",
        "rep_fill_backward",
    ];
    let fixture = build_masm_fixture("ir_rep_byte", &names, &new_scratch());
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
    let metadata = snapshot
        .pe_metadata(Cancellation::NEVER)
        .unwrap()
        .exports
        .unwrap();
    let python = env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into());
    let native_reference = r#"
import ctypes, json, sys
fixture = ctypes.WinDLL(sys.argv[1])
function = getattr(fixture, sys.argv[2])
function.argtypes = [ctypes.c_void_p, ctypes.c_uint64, ctypes.c_uint64]
function.restype = ctypes.c_uint64
results = []
for seed, (offset, source, count) in enumerate(json.loads(sys.argv[3])):
    memory = (ctypes.c_ubyte * 64)(*((i * 37 + seed * 11) & 255 for i in range(64)))
    base = ctypes.addressof(memory)
    value = base + source if sys.argv[2].startswith("rep_copy") else source
    results.append((function(base + offset, value, count), list(memory)))
print(json.dumps(results))
"#;
    for name in names {
        let copy = name.starts_with("rep_copy");
        let backwards = name.ends_with("backward");
        let destination = if backwards { 32 } else { 16 };
        let sources = if copy {
            [destination - 3, destination, destination + 3, 48]
        } else {
            [0, 35, 128, 255]
        };
        let inputs: Vec<_> = (0..=8)
            .flat_map(|count| sources.map(|source| (destination, source, count)))
            .collect();
        let entry = u64::from(
            metadata
                .entries
                .iter()
                .find(|entry| entry.names.iter().any(|export| export.text == name))
                .unwrap()
                .target_rva,
        );
        let ir = snapshot.lift_ir(entry, 100).unwrap();
        let evidence = leaf_ast(&snapshot, &ir);
        assert_eq!(evidence.control_flow.unwrap().unresolved_transfers, 0);
        assert!(
            evidence
                .source
                .contains(if copy { "rep_movsb(" } else { "rep_stosb(" })
        );
        assert!(ast::check::validate(evidence.ast.as_ref().unwrap(), Some(&ir)).is_empty());
        let native = checked_output(
            Command::new(&python)
                .args(["-I", "-c", native_reference])
                .arg(&fixture)
                .arg(name)
                .arg(serde_json::to_string(&inputs).unwrap()),
        );
        let observations: Vec<(u64, Vec<u8>)> = serde_json::from_slice(&native.stdout).unwrap();
        assert_eq!(observations.len(), inputs.len());
        for (seed, ((offset, source, count), (returned, memory))) in
            inputs.into_iter().zip(observations).enumerate()
        {
            const BASE: u64 = 0x9000;
            let state = || {
                let mut machine = Machine::default();
                machine.map_memory(0x8000, vec![0; 0x30], true).unwrap();
                machine
                    .map_memory(
                        BASE,
                        (0..64).map(|i| (i * 37 + seed * 11) as u8).collect(),
                        true,
                    )
                    .unwrap();
                machine.set_register(Gpr::Rsp, 0x8020);
                machine.set_register(Gpr::Rcx, BASE + offset);
                machine.set_register(Gpr::Rdx, if copy { BASE + source } else { source });
                machine.set_register(Gpr::R8, count);
                machine
            };
            let result = compare_leaf(&evidence, &ir, 64, state).unwrap();
            assert_eq!(
                result.machine.register(Gpr::Rax),
                returned,
                "{name} case {seed}"
            );
            assert_eq!(result.machine.register(Gpr::Rcx), 0);
            assert_eq!(result.machine.direction_flag(), Some(false));
            assert_eq!(
                result
                    .machine
                    .memory_writes()
                    .unwrap()
                    .iter()
                    .filter(|write| write.address >= BASE)
                    .count() as u64,
                count
            );
            for (index, byte) in memory.into_iter().enumerate() {
                assert_eq!(
                    result.machine.read_memory(BASE + index as u64, Width::W8),
                    Ok(u64::from(byte)),
                    "{name} case {seed}, byte {index}"
                );
            }
        }
        println!("{name}: 36 MASM comparisons");
    }
}

#[test]
#[ignore = "requires the MSVC x64 assembler and Windows Python"]
fn win64_switch_inside_loop_matches_masm() {
    use aletheia_core::ir::Target;

    let fixture = build_masm_fixture("ir_loop_switch", &["loop_switch"], &new_scratch());
    let raw = fs::read(&fixture).unwrap();
    let snapshot = AnalysisSnapshot::from_bytes(raw.clone());
    let entry = u64::from(
        snapshot
            .function_catalog
            .candidates
            .iter()
            .find(|candidate| candidate.sources.contains(&FunctionSource::Export))
            .unwrap()
            .rva,
    );
    let ir = snapshot.lift_ir(entry, 100).unwrap();
    let [table] = ir.jump_tables.as_slice() else {
        panic!("expected one guarded jump table in the loop");
    };
    assert_eq!(table.cases.len(), 3);
    let decoded = snapshot.disassemble_function(entry, 100).unwrap();
    assert_eq!(decoded.jump_tables, ir.jump_tables);
    let view = snapshot.decompile(entry, 100).unwrap();
    assert_eq!(view.control_flow.unwrap().gotos, 0, "{}", view.source);
    let evidence = snapshot
        .decompile_with_renderer(
            entry,
            100,
            Default::default(),
            Renderer::Ast,
            aletheia_core::cancellation::Cancellation::NEVER,
        )
        .unwrap();
    let flow = evidence.control_flow.unwrap();
    assert_eq!(flow.gotos, 0, "{}", evidence.source);
    assert_eq!(
        flow.unresolved_transfers,
        view.control_flow.unwrap().unresolved_transfers
    );
    let mut scope = None;
    for line in evidence.source.lines() {
        let indent = line.len() - line.trim_start().len();
        if line.trim_start().starts_with("while (") {
            scope = Some(indent);
        }
        if line.trim_start().starts_with("switch (index_") {
            assert!(
                scope.is_some_and(|head| head < indent),
                "{}",
                evidence.source
            );
            break;
        }
    }
    assert!(scope.is_some() && evidence.source.contains("switch (index_"));
    let lines: Vec<_> = view.source.lines().collect();
    let loop_line = lines
        .iter()
        .position(|line| line.trim() == "while (true) {")
        .unwrap();
    let mapped_line = |va| {
        view.source_locations
            .iter()
            .find(|row| row.address == va)
            .unwrap()
            .line
            - 1
    };
    let dispatch_line = mapped_line(table.dispatch_va);
    assert!(loop_line < mapped_line(table.guard_va.unwrap()));
    assert!(mapped_line(table.guard_va.unwrap()) < dispatch_line);
    let indent = |line: &str| line.len() - line.trim_start().len();
    assert!(
        lines[dispatch_line]
            .trim_start()
            .starts_with("switch (index_")
    );
    assert!(indent(lines[dispatch_line]) > indent(lines[loop_line]));

    let mut joins = Vec::new();
    for case in &table.cases {
        let first = ir
            .instructions
            .iter()
            .position(|row| row.source.va == case.target_va)
            .unwrap();
        let tail = &ir.instructions[first + 1];
        let Operation::Jump {
            target: Target::Direct { va: join },
        } = tail.operation
        else {
            panic!("expected a case jump to the shared continuation");
        };
        joins.push((tail.source.va, join));
        assert!(dispatch_line < mapped_line(case.target_va));
        assert!(mapped_line(case.target_va) < mapped_line(tail.source.va));
        assert!(
            lines[mapped_line(tail.source.va)]
                .trim()
                .starts_with("break;")
        );
        assert!(mapped_line(tail.source.va) < mapped_line(join));
    }
    assert!(joins.iter().all(|&(_, join)| join == joins[0].1));
    assert!(ast::check::validate(evidence.ast.as_ref().unwrap(), Some(&ir)).is_empty());

    let table_bytes: Vec<u8> = table
        .cases
        .iter()
        .flat_map(|case| {
            let bytes = &raw[case.file_offset..case.file_offset + case.bytes.len()];
            assert_eq!(bytes, case.bytes);
            bytes.iter().copied()
        })
        .collect();
    let inputs: Vec<(u32, u32)> = (0..=12)
        .flat_map(|count| {
            [0, 1, 2, 3, 7, u32::MAX - 1, u32::MAX, 0x8000_0000].map(|base| (count, base))
        })
        .collect();
    let python = env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into());
    let native_reference = r#"
import ctypes, json, sys
function = ctypes.WinDLL(sys.argv[1]).loop_switch
function.argtypes = [ctypes.c_uint32, ctypes.c_uint32]
function.restype = ctypes.c_uint32
print(json.dumps([function(*args) for args in json.loads(sys.argv[2])]))
"#;
    let request = serde_json::to_string(&inputs).unwrap();
    let observe = |dll: &Path| -> Vec<u32> {
        let output = checked_output(
            Command::new(&python)
                .args(["-I", "-c", native_reference])
                .arg(dll)
                .arg(&request),
        );
        serde_json::from_slice(&output.stdout).unwrap()
    };
    let expected = observe(&fixture);
    assert_eq!(expected.len(), inputs.len());
    check_fixture_c(&snapshot, entry, "loop_switch", &expected, observe);
    for ((count, base), expected) in inputs.iter().copied().zip(expected) {
        let state = || {
            let mut machine = Machine::default();
            machine
                .map_memory(0x8000, 0x30_0000u64.to_le_bytes().to_vec(), false)
                .unwrap();
            machine
                .map_memory(table.table_va, table_bytes.clone(), false)
                .unwrap();
            machine.set_register(Gpr::Rsp, 0x8000);
            machine.set_register(Gpr::Rcx, u64::from(count));
            machine.set_register(Gpr::Rdx, u64::from(base));
            machine
        };
        let result = state().run(&ir, 512).unwrap();
        let ast = aletheia_core::decompile::eval::run(
            evidence.ast.as_ref().unwrap(),
            state(),
            4096,
            aletheia_core::cancellation::Cancellation::NEVER,
        )
        .unwrap_or_else(|error| {
            panic!("loop_switch({count}, {base}): {error}\n{}", evidence.source)
        });
        assert_eq!(ast.return_value, Some(u64::from(expected)));
        assert_eq!(ast.branches, result.branches);
        assert_eq!(ast.switches, result.switches);
        assert_eq!(
            result.machine.register(Gpr::Rax),
            u64::from(expected),
            "loop_switch({count}, {base})"
        );
        let selectors = || {
            (1..=count)
                .rev()
                .map(|remaining| base.wrapping_add(remaining))
        };
        assert!(
            result
                .switches
                .iter()
                .map(|outcome| outcome.case_index)
                .eq(selectors().filter(|index| *index < 3))
        );
        assert!(
            result
                .branches
                .iter()
                .filter(|branch| Some(branch.source_va) == table.guard_va)
                .map(|branch| branch.taken)
                .eq(selectors().map(|index| index >= 3))
        );
    }

    // Redirect one case to the latch. Inspect these bytes statically only.
    // The case bypasses the join and resumes the enclosing loop.
    let latch = ir.instructions[ir.instructions.len() - 2].source.va;
    let jump = decoded
        .instructions
        .iter()
        .find(|row| row.address == joins[2].0)
        .unwrap();
    let rva = u32::try_from(jump.address - snapshot.pe.image_base).unwrap();
    let section = snapshot
        .pe
        .sections
        .iter()
        .find(|section| section.contains_rva(rva))
        .unwrap();
    let offset = (section.raw_ptr + rva - section.vaddr) as usize;
    let delta = i64::try_from(latch).unwrap() - i64::try_from(jump.end()).unwrap();
    let mut split_join = raw;
    assert_eq!(&split_join[offset..offset + jump.bytes.len()], jump.bytes);
    match jump.bytes.as_slice() {
        [0xeb, _] => split_join[offset + 1] = i8::try_from(delta).unwrap() as u8,
        [0xe9, _, _, _, _] => split_join[offset + 1..offset + 5]
            .copy_from_slice(&i32::try_from(delta).unwrap().to_le_bytes()),
        _ => panic!("unexpected direct jump encoding"),
    }
    let split = AnalysisSnapshot::from_bytes(split_join);
    assert_eq!(
        split.lift_ir(entry, 100).unwrap().jump_tables,
        ir.jump_tables
    );
    let fallback = render_native(&split, entry, 100, Renderer::Legacy);
    assert!(
        fallback.source.contains(&format!("goto L_{latch:x};")),
        "{}",
        fallback.source
    );
    let structured = split.decompile(entry, 100).unwrap();
    assert_eq!(
        structured.dialect,
        Some(aletheia_core::decompile::render::Dialect::Evidence)
    );
    let resume = structured
        .source_locations
        .iter()
        .find(|location| location.address == jump.address)
        .expect("the redirected native case jump is mapped");
    let lines: Vec<_> = structured.source.lines().map(str::trim).collect();
    let label = lines[resume.line - 1]
        .strip_prefix("continue ")
        .and_then(|line| line.strip_suffix(';'))
        .unwrap_or_else(|| panic!("{}", structured.source));
    let declaration = format!("{label}:");
    let owner = lines
        .iter()
        .position(|line| *line == declaration)
        .expect("the named continue has an enclosing loop");
    assert_eq!(lines[owner + 1], "while (true) {");
    assert!(
        structured.source_locations.iter().any(|location| {
            location.address == ir.instructions[1].source.va && location.line == owner + 3
        }),
        "{}",
        structured.source
    );
    println!(
        "loop switch matched {} MASM returns and case traces",
        inputs.len()
    );
}

#[test]
#[ignore = "requires the MSVC x64 assembler and Windows Python"]
fn win64_irreducible_cycles_match_masm() {
    use aletheia_core::cancellation::Cancellation;
    use aletheia_core::decompile::eval;

    let names = ["two_entry_cycle", "nested_two_entry_cycle"];
    let fixture = build_masm_fixture("ir_irreducible", &names, &new_scratch());
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
    let exports = snapshot
        .pe_metadata(Cancellation::NEVER)
        .unwrap()
        .exports
        .unwrap();
    let inputs: Vec<(u32, u32)> = (0..=12)
        .flat_map(|count| {
            [0, 1, 2, 3, 4, u32::MAX - 1, u32::MAX, 0x8000_0000].map(|mode| (count, mode))
        })
        .chain((0..64_u32).map(|seed| {
            let mixed = seed.wrapping_mul(0x9e37_79b9).rotate_left(13);
            (mixed % 17, mixed.rotate_left(11))
        }))
        .collect();
    let python = env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into());
    let native_reference = r#"
import ctypes, json, sys
function = getattr(ctypes.WinDLL(sys.argv[1]), sys.argv[2])
function.argtypes = [ctypes.c_uint32, ctypes.c_uint32]
function.restype = ctypes.c_uint32
print(json.dumps([function(*args) for args in json.loads(sys.argv[3])]))
"#;
    for name in names {
        let entry = u64::from(
            exports
                .entries
                .iter()
                .find(|entry| entry.names.iter().any(|export| export.text == name))
                .unwrap()
                .target_rva,
        );
        let ir = snapshot.lift_ir(entry, 100).unwrap();
        let (selector, first, second) = ir
            .instructions
            .iter()
            .find_map(|row| {
                let Operation::Branch {
                    condition: Condition::NotEqual,
                    target_va,
                    fallthrough_va,
                    ..
                } = row.operation
                else {
                    return None;
                };
                (target_va > row.source.va).then_some((row.source.va, fallthrough_va, target_va))
            })
            .unwrap();
        let rendered = render_native(&snapshot, entry, 100, Renderer::Legacy);
        let flow = rendered.irreducible_flow.as_ref().unwrap();
        assert!(!flow.scan_limited);
        let [region] = flow.regions.as_slice() else {
            panic!("expected one two-entry region for {name}");
        };
        assert_eq!(region.instruction_count, 7);
        let mut entries: Vec<_> = region.entries.iter().collect();
        entries.sort_by_key(|entry| entry.address);
        assert!(
            entries
                .iter()
                .map(|entry| entry.address)
                .eq([first, second])
        );
        for entry in entries {
            assert!(!entry.function_entry);
            assert_eq!(entry.predecessors.as_slice(), &[selector]);
            assert!(
                rendered
                    .source
                    .contains(&format!("goto L_{:x};", entry.address)),
                "{}",
                rendered.source
            );
            assert!(
                rendered
                    .source_locations
                    .iter()
                    .any(|row| row.address == entry.address)
            );
        }
        let selected = rendered
            .source_locations
            .iter()
            .find(|row| row.address == selector)
            .unwrap();
        assert!(
            rendered
                .source
                .lines()
                .nth(selected.line - 1)
                .unwrap()
                .contains(&format!("goto L_{second:x};"))
        );
        assert!(rendered.control_flow.unwrap().gotos >= 2);
        let mut mapped: Vec<_> = rendered
            .source_locations
            .iter()
            .map(|site| site.address)
            .collect();
        mapped.sort_unstable();
        assert!(
            mapped
                .into_iter()
                .eq(ir.instructions.iter().map(|row| row.source.va))
        );

        let evidence = snapshot
            .decompile_with_renderer(
                entry,
                100,
                Default::default(),
                Renderer::Ast,
                Cancellation::NEVER,
            )
            .unwrap();
        let ast = evidence.ast.as_ref().unwrap();
        assert_eq!(
            evidence.control_flow.unwrap().gotos,
            1,
            "{}",
            evidence.source
        );
        assert!(evidence.source.contains("do {"));
        assert!(
            evidence
                .source
                .contains(&format!("goto L_{second:x}; /* multi-entry loop */"))
        );
        assert_eq!(evidence.irreducible_flow.as_ref(), Some(flow));

        let native = checked_output(
            Command::new(&python)
                .args(["-I", "-c", native_reference])
                .arg(&fixture)
                .arg(name)
                .arg(serde_json::to_string(&inputs).unwrap()),
        );
        let expected: Vec<u32> = serde_json::from_slice(&native.stdout).unwrap();
        assert_eq!(expected.len(), inputs.len());
        for ((count, mode), expected) in inputs.iter().copied().zip(expected) {
            let state = || {
                let mut machine = Machine::default().with_memory_write_trace();
                machine
                    .map_memory(0x8000, 0x30_0000u64.to_le_bytes().to_vec(), false)
                    .unwrap();
                machine.set_register(Gpr::Rsp, 0x8000);
                machine.set_register(Gpr::Rcx, 0x1234_5678_0000_0000 | u64::from(count));
                machine.set_register(Gpr::Rdx, 0x9876_5432_0000_0000 | u64::from(mode));
                machine
            };
            let result = state().run(&ir, 512).unwrap();
            assert_eq!(
                result.machine.register(Gpr::Rax),
                u64::from(expected),
                "{name}({count}, {mode})"
            );
            let actual =
                eval::run(ast, state(), 4096, Cancellation::NEVER).unwrap_or_else(|error| {
                    panic!("{name}({count}, {mode}): {error}\n{}", evidence.source)
                });
            assert_eq!(
                actual.return_value,
                Some(u64::from(expected)),
                "{name}({count}, {mode})"
            );
            assert_eq!(actual.branches, result.branches, "{name}({count}, {mode})");
            assert_eq!(
                actual.return_address,
                Some(result.return_address),
                "{name}({count}, {mode})"
            );
            assert_eq!(
                actual.machine.register(Gpr::Rsp),
                result.machine.register(Gpr::Rsp),
                "{name}({count}, {mode})"
            );
            assert_eq!(
                actual.machine.memory_writes(),
                result.machine.memory_writes(),
                "{name}({count}, {mode})"
            );
        }
        println!(
            "{name}: {} AST, IR, and MASM comparisons and both external entry edges",
            inputs.len()
        );
    }
}

#[test]
#[ignore = "requires the MSVC x64 assembler and Windows Python"]
fn win64_scalar_moves_preserve_bits_and_lanes_masm() {
    use aletheia_core::cancellation::Cancellation;
    use aletheia_core::ir::{ScalarLocation, ScalarWidth, Xmm};

    const STACK: u64 = 0x8000;
    const OUTPUT: u64 = 0x9000;
    const INPUT: u64 = 0xa000;
    const XMM0_SEED: u128 = 0x0123_4567_89ab_cdef_fedc_ba98_7654_3210;
    const XMM1_SEED: u128 = 0x4567_89ab_cdef_0123_3210_fedc_ba98_7654;
    const XMM2_SEED: u128 = 0x89ab_cdef_0123_4567_7654_3210_fedc_ba98;
    const F32_FINITE: &[u64] = &[
        0,
        0x8000_0000,
        1,
        0x8000_0001,
        0x0080_0000,
        0x8080_0000,
        0x7f7f_ffff,
        0xff7f_ffff,
        0x3f80_0000,
        0xc049_0fdb,
    ];
    const F64_FINITE: &[u64] = &[
        0,
        0x8000_0000_0000_0000,
        1,
        0x8000_0000_0000_0001,
        0x0010_0000_0000_0000,
        0x8010_0000_0000_0000,
        0x7fef_ffff_ffff_ffff,
        0xffef_ffff_ffff_ffff,
        0x3ff0_0000_0000_0000,
        0xc009_21fb_5444_2d18,
    ];
    // Raw payloads are tested directly because host Python can quiet signaling NaNs.
    const F32_SPECIAL: &[u64] = &[0x7f80_0000, 0xff80_0000, 0x7fc0_1234, 0x7f80_0001];
    const F64_SPECIAL: &[u64] = &[
        0x7ff0_0000_0000_0000,
        0xfff0_0000_0000_0000,
        0x7ff8_0000_0000_1234,
        0x7ff0_0000_0000_0001,
    ];

    let names = ["copy_float", "load_double"];
    let scratch = new_scratch();
    let fixture = build_masm_fixture("ir_scalar_moves", &names, &scratch);
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
    let exports = snapshot
        .pe_metadata(Cancellation::NEVER)
        .unwrap()
        .exports
        .unwrap();
    let python = env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into());
    let native_reference = r#"
import ctypes, json, struct, sys
name = sys.argv[2]
is_float = name == "copy_float"
size, form, value_type = (4, "f", ctypes.c_float) if is_float else (8, "d", ctypes.c_double)
function = getattr(ctypes.WinDLL(sys.argv[1]), name)
function.argtypes = [ctypes.c_void_p, value_type if is_float else ctypes.c_void_p]
function.restype = value_type
results = []
for bits in json.loads(sys.argv[3]):
    value = value_type.from_buffer_copy(bits.to_bytes(size, "little"))
    output = (ctypes.c_ubyte * 16)(*([0xa5] * 16))
    result = function(output, value if is_float else ctypes.byref(value))
    assert bytes(output)[size:] == bytes([0xa5] * (16 - size))
    results.append([int.from_bytes(bytes(output)[:size], "little"),
                    int.from_bytes(struct.pack("<" + form, result), "little")])
print(json.dumps(results))
"#;
    let mut c_units = Vec::new();
    let mut replays = Vec::new();
    for (name, scalar_width, memory_width, finite, special) in [
        (
            "copy_float",
            ScalarWidth::W32,
            Width::W32,
            F32_FINITE,
            F32_SPECIAL,
        ),
        (
            "load_double",
            ScalarWidth::W64,
            Width::W64,
            F64_FINITE,
            F64_SPECIAL,
        ),
    ] {
        let entry = u64::from(
            exports
                .entries
                .iter()
                .find(|entry| entry.names.iter().any(|export| export.text == name))
                .unwrap()
                .target_rva,
        );
        let analysis = snapshot.analyze_ir(entry, 20).unwrap();
        let ir = &analysis.ir;
        let ast = leaf_ast(&snapshot, ir);
        let frame = &analysis.frame;
        let instructions: Vec<_> = ir.instructions.iter().map(|row| &row.operation).collect();
        let is_float = name == "copy_float";
        if is_float {
            assert!(matches!(instructions.as_slice(), [
                Operation::ScalarMove { destination: ScalarLocation::Xmm { register: Xmm::Xmm0 }, source: ScalarLocation::Xmm { register: Xmm::Xmm1 }, width: ScalarWidth::W32 },
                Operation::ScalarMove { destination: ScalarLocation::Memory { address }, source: ScalarLocation::Xmm { register: Xmm::Xmm0 }, width: ScalarWidth::W32 },
                Operation::Return { .. },
            ] if address.base == Some(Gpr::Rcx)));
            let [argument] = frame.scalar_arguments.as_slice() else {
                panic!("expected one scalar argument");
            };
            assert_eq!(argument.position, 2);
            assert_eq!(argument.register, Xmm::Xmm1);
            assert_eq!(argument.width, ScalarWidth::W32);
        } else {
            assert!(matches!(instructions.as_slice(), [
                Operation::ScalarMove { destination: ScalarLocation::Xmm { register: Xmm::Xmm2 }, source: ScalarLocation::Memory { address: input }, width: ScalarWidth::W64 },
                Operation::ScalarMove { destination: ScalarLocation::Xmm { register: Xmm::Xmm0 }, source: ScalarLocation::Xmm { register: Xmm::Xmm2 }, width: ScalarWidth::W64 },
                Operation::ScalarMove { destination: ScalarLocation::Memory { address: output }, source: ScalarLocation::Xmm { register: Xmm::Xmm0 }, width: ScalarWidth::W64 },
                Operation::Return { .. },
            ] if input.base == Some(Gpr::Rdx) && output.base == Some(Gpr::Rcx)));
            assert!(frame.scalar_arguments.is_empty());
        }
        assert_eq!(frame.scalar_result, Some(scalar_width));

        let request = serde_json::to_string(finite).unwrap();
        let native = checked_output(
            Command::new(&python)
                .args(["-I", "-c", native_reference])
                .arg(&fixture)
                .arg(name)
                .arg(&request),
        );
        let observed: Vec<(u64, u64)> = serde_json::from_slice(&native.stdout).unwrap();
        c_units.push(rendered_fixture_unit(&snapshot, entry, name));
        replays.push(LegacyScalarReplay {
            name,
            request: Some(request),
            cases: observed.len(),
            output: native.stdout,
        });
        assert!(
            observed
                .into_iter()
                .eq(finite.iter().map(|&bits| (bits, bits)))
        );
        let mask = if is_float {
            u128::from(u32::MAX)
        } else {
            u128::from(u64::MAX)
        };
        for bits in finite.iter().chain(special).copied() {
            let source = if is_float {
                (XMM1_SEED & !mask) | u128::from(bits)
            } else {
                XMM1_SEED
            };
            let state = || {
                let mut machine = Machine::default();
                machine
                    .map_memory(STACK, 0x30_0000u64.to_le_bytes().to_vec(), false)
                    .unwrap();
                machine.map_memory(OUTPUT, vec![0xa5; 16], true).unwrap();
                machine.set_register(Gpr::Rsp, STACK);
                machine.set_register(Gpr::Rcx, OUTPUT);
                machine.set_xmm(Xmm::Xmm0, XMM0_SEED);
                machine.set_xmm(Xmm::Xmm2, XMM2_SEED);
                machine.set_xmm(Xmm::Xmm1, source);
                if !is_float {
                    machine
                        .map_memory(INPUT, bits.to_le_bytes().to_vec(), false)
                        .unwrap();
                    machine.set_register(Gpr::Rdx, INPUT);
                }
                machine
            };
            let result = compare_leaf(&ast, ir, 20, state).unwrap().machine;
            assert_eq!(
                result.read_memory(OUTPUT, memory_width).unwrap(),
                bits,
                "{name}({bits:#x})"
            );
            assert_eq!(
                result.read_memory(OUTPUT + 8, Width::W64).unwrap(),
                0xa5a5_a5a5_a5a5_a5a5
            );
            assert_eq!(
                result.xmm(Xmm::Xmm0),
                (XMM0_SEED & !mask) | u128::from(bits)
            );
            assert_eq!(result.xmm(Xmm::Xmm1), source);
            if is_float {
                assert_eq!(
                    result.read_memory(OUTPUT + 4, Width::W32).unwrap(),
                    0xa5a5_a5a5
                );
                assert_eq!(result.xmm(Xmm::Xmm2), XMM2_SEED);
            } else {
                assert_eq!(result.xmm(Xmm::Xmm2), u128::from(bits));
                assert_eq!(result.read_memory(INPUT, Width::W64).unwrap(), bits);
            }
        }
        println!(
            "{name}: {} native bit matches and {} interpreter bit patterns",
            finite.len(),
            finite.len() + special.len()
        );
    }
    compare_legacy_scalar_replays(&scratch, &python, native_reference, &c_units, &replays);
}

#[test]
#[ignore = "requires the MSVC x64 assembler and Windows Python"]
fn win64_scalar_local_calls_keep_bit_values_and_provenance_masm() {
    use aletheia_core::cancellation::Cancellation;
    use aletheia_core::ir::calls::ScalarValueOrigin;
    use aletheia_core::ir::deobf::{Input, InputOrigin, MemoryInput, RegisterInput};
    use aletheia_core::ir::{ScalarLocation, ScalarWidth, Xmm};

    let names = [
        "forward_scalar",
        "copy_scalar",
        "chain_scalar",
        "load_scalar",
        "merge_scalar",
    ];
    let fixture = build_masm_fixture("ir_scalar_calls", &names, &new_scratch());
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
    let exports = snapshot
        .pe_metadata(Cancellation::NEVER)
        .unwrap()
        .exports
        .unwrap();
    let patterns = [
        0u32,
        0x8000_0000,
        1,
        0x8000_0001,
        0x0080_0000,
        0x8080_0000,
        0x7f7f_ffff,
        0xff7f_ffff,
        0x3f80_0000,
        0xc049_0fdb,
    ];
    let python = env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into());
    let native_reference = r#"
import ctypes, json, struct, sys
name, patterns = sys.argv[2], json.loads(sys.argv[3])
function = getattr(ctypes.WinDLL(sys.argv[1]), name)
ptr, f32 = ctypes.c_void_p, ctypes.c_float
arguments = {
    "forward_scalar": [f32], "copy_scalar": [ctypes.c_uint64, f32],
    "chain_scalar": [f32], "load_scalar": [ptr],
    "merge_scalar": [ctypes.c_uint32, f32, f32],
}
function.argtypes = [ptr, *arguments[name]]
function.restype = f32
results = []
for index, bits in enumerate(patterns):
    first = f32.from_buffer_copy(bits.to_bytes(4, "little"))
    other = patterns[(index + 3) % len(patterns)]
    second = f32.from_buffer_copy(other.to_bytes(4, "little"))
    for mode in (0, 1) if name == "merge_scalar" else (0,):
        output = (ctypes.c_uint32 * 2)(0xa5a5a5a5, 0xa5a5a5a5)
        if name == "copy_scalar":
            actual = function(output, 0xfeedbeefa5a55a5a, first)
        elif name == "load_scalar":
            actual = function(output, ctypes.byref(first))
        elif name == "merge_scalar":
            actual = function(output, mode, first, second)
        else:
            actual = function(output, first)
        assert output[1] == 0xa5a5a5a5
        results.append([int.from_bytes(struct.pack("<f", actual), "little"), output[0]])
print(json.dumps(results))
"#;

    let mut writer_rva = None;
    for name in names {
        let entry = u64::from(
            exports
                .entries
                .iter()
                .find(|entry| entry.names.iter().any(|export| export.text == name))
                .unwrap()
                .target_rva,
        );
        let analysis = snapshot.analyze_ir(entry, 100).unwrap();
        let frame = &analysis.frame;
        let ir = &analysis.ir;
        let sites = &frame.call_sites;
        assert_eq!(frame.scalar_result, Some(ScalarWidth::W32), "{name}");
        assert_eq!(
            sites.len(),
            if name == "chain_scalar" { 2 } else { 1 },
            "{name}"
        );
        let writer = &sites[0];
        assert_eq!(
            *writer_rva.get_or_insert(writer.target_rva),
            writer.target_rva
        );
        assert_eq!(
            writer.observed_scalar_result,
            Some(ScalarWidth::W32),
            "{name}"
        );
        assert!(
            writer
                .arguments
                .iter()
                .any(|argument| argument.position == 1 && argument.register.parent == Gpr::Rcx)
        );
        let [argument] = writer.scalar_arguments.as_slice() else {
            panic!("expected one scalar argument at the writer call in {name}");
        };
        assert_eq!(
            (argument.position, argument.register, argument.width),
            (2, Xmm::Xmm1, ScalarWidth::W32)
        );
        assert!(!argument.callee_uses.is_empty());

        let scalar_definition = || {
            ir.instructions
                .iter()
                .find(|row| {
                    matches!(
                        row.operation,
                        Operation::ScalarMove {
                            destination: ScalarLocation::Xmm {
                                register: Xmm::Xmm1
                            },
                            ..
                        }
                    )
                })
                .unwrap()
                .source
        };
        let origin = match name {
            "forward_scalar" | "chain_scalar" => ScalarValueOrigin::Forwarded,
            "copy_scalar" => ScalarValueOrigin::ForwardedRegister {
                input: Xmm::Xmm2,
                definition: scalar_definition(),
            },
            "load_scalar" => ScalarValueOrigin::Computed {
                definition: scalar_definition(),
            },
            "merge_scalar" => ScalarValueOrigin::Merged,
            _ => unreachable!(),
        };
        assert_eq!(argument.value, origin, "{name}");
        if name == "chain_scalar" {
            let consumer = &sites[1];
            assert_ne!(consumer.target_rva, writer.target_rva);
            assert_eq!(consumer.observed_scalar_result, Some(ScalarWidth::W32));
            let [argument] = consumer.scalar_arguments.as_slice() else {
                panic!("expected one scalar argument at the consumer call");
            };
            assert_eq!(
                (argument.position, argument.register, argument.width),
                (1, Xmm::Xmm0, ScalarWidth::W32)
            );
            assert_eq!(
                argument.value,
                ScalarValueOrigin::CallResult {
                    definition: writer.source
                }
            );
            assert!(!argument.callee_uses.is_empty());
        }

        let native = checked_output(
            Command::new(&python)
                .args(["-I", "-c", native_reference])
                .arg(&fixture)
                .arg(name)
                .arg(serde_json::to_string(&patterns).unwrap()),
        );
        let observed: Vec<(u32, u32)> = serde_json::from_slice(&native.stdout).unwrap();
        let expected: Vec<_> = if name == "merge_scalar" {
            patterns
                .iter()
                .enumerate()
                .flat_map(|(index, &bits)| {
                    let other = patterns[(index + 3) % patterns.len()];
                    [(bits, bits), (other, other)]
                })
                .collect()
        } else {
            patterns.iter().map(|&bits| (bits, bits)).collect()
        };
        assert_eq!(observed, expected, "{name}");
        if name == "load_scalar" {
            const SOURCE: u64 = 0x2000;
            let inputs = (0..64_u32)
                .map(|index| {
                    let bits = patterns
                        .get(index as usize)
                        .copied()
                        .unwrap_or_else(|| index.wrapping_mul(0x9e37_79b9));
                    Input {
                        index,
                        origin: InputOrigin::Supplied,
                        registers: vec![
                            RegisterInput {
                                register: Gpr::Rcx,
                                value: 0x4000,
                            },
                            RegisterInput {
                                register: Gpr::Rdx,
                                value: SOURCE,
                            },
                        ],
                        xmm: Vec::new(),
                        memory: vec![MemoryInput {
                            va: SOURCE,
                            bytes: bits.to_le_bytes().to_vec(),
                        }],
                    }
                })
                .collect();
            let pages = vec![MemoryInput {
                va: SOURCE,
                bytes: vec![0; 4],
            }];
            let view = snapshot
                .decompile_with_renderer(
                    entry,
                    100,
                    Default::default(),
                    Renderer::Ast,
                    Cancellation::NEVER,
                )
                .unwrap();
            let report = eval::validate_inputs(
                view.ast.as_ref().unwrap(),
                ir,
                inputs,
                pages,
                Cancellation::NEVER,
            )
            .unwrap();
            assert_ast_validation(&report, name, &view);
        } else {
            assert_seeded_ast_validation(&snapshot, entry, name);
        }
        println!(
            "{name}: {} native return and store bit matches; scalar call evidence",
            observed.len()
        );
    }
}

#[test]
#[ignore = "requires the MSVC x64 assembler and Windows Python"]
fn win64_scalar_arithmetic_matches_bits_and_mxcsr_masm() {
    use aletheia_core::cancellation::Cancellation;
    use aletheia_core::ir::{ScalarLocation, ScalarOperator, ScalarWidth, Xmm};

    const STACK: u64 = 0x8000;
    const OUTPUT: u64 = 0x9000;
    const INPUT: u64 = 0xa000;
    const MASKED: u16 = 0x1f80;
    const HOST: u16 = 0x5f9d;

    let functions = [
        ("add_f32", ScalarOperator::Add, ScalarWidth::W32, false),
        ("sub_f32", ScalarOperator::Subtract, ScalarWidth::W32, true),
        ("mul_f32", ScalarOperator::Multiply, ScalarWidth::W32, false),
        ("div_f32", ScalarOperator::Divide, ScalarWidth::W32, true),
        ("add_f64", ScalarOperator::Add, ScalarWidth::W64, true),
        ("sub_f64", ScalarOperator::Subtract, ScalarWidth::W64, false),
        ("mul_f64", ScalarOperator::Multiply, ScalarWidth::W64, true),
        ("div_f64", ScalarOperator::Divide, ScalarWidth::W64, false),
    ];
    let names = functions.map(|(name, ..)| name);
    let scratch = new_scratch();
    let fixture = build_masm_fixture("ir_scalar_arithmetic", &names, &scratch);
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
    let exports = snapshot
        .pe_metadata(Cancellation::NEVER)
        .unwrap()
        .exports
        .unwrap();
    let python = env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into());
    let native_reference = r#"
import ctypes, json, struct, sys
name = sys.argv[2]
function = getattr(ctypes.WinDLL(sys.argv[1]), name)
function.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
function.restype = None
size = 4 if name.endswith("f32") else 8
results = []
for left, right, mxcsr in json.loads(sys.argv[3]):
    source = (ctypes.c_ubyte * 20).from_buffer_copy(struct.pack("<QQI", left, right, mxcsr))
    output = (ctypes.c_ubyte * 20)(*([0xa5] * 20))
    function(output, source)
    data = bytes(output)
    status, saved, restored = struct.unpack_from("<III", data, 8)
    assert saved == restored, (name, mxcsr, saved, restored)
    assert (status ^ mxcsr) & ~0x3f == 0
    if size == 4:
        assert data[4:8] == bytes([0xa5] * 4)
    results.append([int.from_bytes(data[:size], "little"), status])
print(json.dumps(results))
"#;

    let mut c_units = Vec::new();
    let mut replays = Vec::new();
    for (name, operator, width, from_memory) in functions {
        let entry = u64::from(
            exports
                .entries
                .iter()
                .find(|entry| entry.names.iter().any(|export| export.text == name))
                .unwrap()
                .target_rva,
        );
        let ir = snapshot.lift_ir(entry, 64).unwrap();
        let arithmetic: Vec<_> = ir
            .instructions
            .iter()
            .filter_map(|row| match &row.operation {
                Operation::ScalarArithmetic {
                    destination,
                    source,
                    width,
                    operator,
                } => Some((*destination, source, *width, *operator)),
                _ => None,
            })
            .collect();
        let [(destination, source, actual_width, actual_operator)] = arithmetic.as_slice() else {
            panic!("expected one scalar arithmetic instruction in {name}");
        };
        assert_eq!(
            (*destination, *actual_width, *actual_operator),
            (Xmm::Xmm0, width, operator)
        );
        if from_memory {
            let ScalarLocation::Memory { address } = source else {
                panic!("expected a memory operand in {name}");
            };
            assert_eq!((address.base, address.displacement), (Some(Gpr::Rdx), 8));
        } else {
            assert!(matches!(
                source,
                ScalarLocation::Xmm {
                    register: Xmm::Xmm1
                }
            ));
        }

        let single = width == ScalarWidth::W32;
        let memory_width = if single { Width::W32 } else { Width::W64 };
        let (fraction, bias, sign) = if single {
            (23, 127, 1 << 31)
        } else {
            (52, 1023, 1 << 63)
        };
        let power = |exponent| u64::try_from(bias + exponent).unwrap() << fraction;
        let one = power(0);
        let two = power(1);
        let half = power(-1);
        let quiet = 1u64 << (fraction - 1);
        let three = two | quiet;
        let infinity = ((bias * 2 + 1) as u64) << fraction;
        let maximum = infinity - 1;
        let minimum = 1u64 << fraction;
        let (tie, overflow, tiny, tiny_extra, invalid) = match operator {
            ScalarOperator::Add => (
                (one, power(-fraction - 1)),
                (maximum, maximum),
                (minimum, sign | (minimum - 1)),
                (1, 1),
                (infinity, sign | infinity),
            ),
            ScalarOperator::Subtract => (
                (one, power(-fraction - 2)),
                (maximum, sign | maximum),
                (minimum, minimum - 1),
                (1, 0),
                (infinity, infinity),
            ),
            ScalarOperator::Multiply => (
                (one | quiet, one + 1),
                (maximum, two),
                (minimum, half),
                (minimum, half - 1),
                (0, infinity),
            ),
            ScalarOperator::Divide => (
                (one, three),
                (maximum, half),
                (minimum, three),
                (minimum, two),
                (0, 0),
            ),
            ScalarOperator::Minimum | ScalarOperator::Maximum => {
                unreachable!("selection has its own fixture matrix")
            }
        };
        let negative = |(left, right)| {
            let negated_right =
                if matches!(operator, ScalarOperator::Add | ScalarOperator::Subtract) {
                    right ^ sign
                } else {
                    right
                };
            (left ^ sign, negated_right)
        };
        let mut cases = Vec::new();
        for rounding in 0..4u16 {
            let mxcsr = MASKED | (rounding << 13);
            cases.extend(
                [
                    tie,
                    negative(tie),
                    overflow,
                    negative(overflow),
                    (0, sign),
                    (sign, 0),
                ]
                .map(|(left, right)| (left, right, mxcsr)),
            );
        }
        for control in [0, 0x40, 0x8000, 0x8040] {
            cases.extend(
                [(1, one), (one, sign | 1), tiny, tiny_extra]
                    .map(|(left, right)| (left, right, MASKED | control)),
            );
        }
        let (qa, qb) = (infinity | quiet | 0x123, sign | infinity | quiet | 0x456);
        let (sa, sb) = (infinity | 0x234, sign | infinity | 0x567);
        cases.extend(
            [
                invalid,
                (qa, qb),
                (qa, sb),
                (sa, qb),
                (sa, sb),
                (one, qb),
                (qa, one),
                (one, sb),
                (sa, one),
                (sa, 1),
                (1, qb),
            ]
            .map(|(left, right)| (left, right, MASKED)),
        );
        if operator == ScalarOperator::Divide {
            cases.extend(
                [(one, 0), (one, sign), (infinity, infinity), (1, 0)]
                    .map(|(left, right)| (left, right, MASKED)),
            );
        }
        if operator == ScalarOperator::Multiply {
            // Exact halfway value just below the minimum normal result.
            for rounding in 0..4u16 {
                let mxcsr = MASKED | (rounding << 13);
                cases.extend([
                    (minimum, one - 1, mxcsr),
                    (minimum, one - 1, mxcsr | 0x8000),
                ]);
            }
        }
        cases.push((tie.0, tie.1, MASKED | 0x0d));

        let request = serde_json::to_string(&cases).unwrap();
        let native = checked_output(
            Command::new(&python)
                .args(["-I", "-c", native_reference])
                .arg(&fixture)
                .arg(name)
                .arg(&request),
        );
        let observed: Vec<(u64, u16)> = serde_json::from_slice(&native.stdout).unwrap();
        c_units.push(rendered_fixture_unit(&snapshot, entry, name));
        replays.push(LegacyScalarReplay {
            name,
            request: Some(request),
            cases: observed.len(),
            output: native.stdout,
        });
        assert_eq!(observed.len(), cases.len());
        let view = snapshot
            .decompile_with_renderer(
                entry,
                64,
                Default::default(),
                Renderer::Ast,
                Cancellation::NEVER,
            )
            .unwrap();
        let ast = view.ast.unwrap();
        for ((left, right, mxcsr), (bits, status)) in cases.iter().copied().zip(observed) {
            let mut packet = left.to_le_bytes().to_vec();
            packet.extend_from_slice(&right.to_le_bytes());
            packet.extend_from_slice(&u32::from(mxcsr).to_le_bytes());
            let state = || {
                let mut machine = Machine::default().with_memory_write_trace();
                machine
                    .map_memory(STACK, 0x30_0000u64.to_le_bytes().to_vec(), false)
                    .unwrap();
                machine.map_memory(OUTPUT, vec![0xa5; 20], true).unwrap();
                machine.map_memory(INPUT, packet.clone(), false).unwrap();
                machine.set_register(Gpr::Rsp, STACK);
                machine.set_register(Gpr::Rcx, OUTPUT);
                machine.set_register(Gpr::Rdx, INPUT);
                machine.set_mxcsr(HOST);
                machine
            };
            let details = format!("{name}({left:#x}, {right:#x}, {mxcsr:#x})");
            let reference = state()
                .run(&ir, 64)
                .unwrap_or_else(|error| panic!("{details}: {error}"));
            let actual = eval::run(&ast, state(), 4096, Cancellation::NEVER)
                .unwrap_or_else(|error| panic!("{details}: {error}\n{}", view.source));
            assert_same_integer_state(&actual, &reference);
            assert_eq!(actual.machine.xmm(Xmm::Xmm0), u128::from(bits), "{details}");
            assert_eq!(actual.machine.mxcsr(), HOST, "{details}");
            let result = &reference.machine;
            assert_eq!(
                result.read_memory(OUTPUT, memory_width).unwrap(),
                bits,
                "{details}"
            );
            assert_eq!(result.xmm(Xmm::Xmm0), u128::from(bits), "{details}");
            assert_eq!(
                result.read_memory(OUTPUT + 8, Width::W32).unwrap(),
                u64::from(status),
                "{details}"
            );
            assert_eq!(
                result.read_memory(OUTPUT + 12, Width::W32).unwrap(),
                u64::from(HOST)
            );
            assert_eq!(
                result.read_memory(OUTPUT + 16, Width::W32).unwrap(),
                u64::from(HOST)
            );
            assert_eq!(result.mxcsr(), HOST);
            if single {
                assert_eq!(
                    result.read_memory(OUTPUT + 4, Width::W32).unwrap(),
                    0xa5a5_a5a5
                );
            }
        }
        println!(
            "{name}: {} exact native result and MXCSR comparisons",
            cases.len()
        );
    }
    compare_legacy_scalar_replays(&scratch, &python, native_reference, &c_units, &replays);
}

#[test]
#[ignore = "requires the MSVC x64 assembler and Windows Python"]
fn win64_scalar_compare_matches_flags_and_mxcsr_masm() {
    use aletheia_core::cancellation::Cancellation;
    use aletheia_core::ir::evaluate::Flags;
    use aletheia_core::ir::{
        Location, RegisterPart, ScalarCompareMode, ScalarLocation, ScalarWidth, Xmm,
    };

    const STACK: u64 = 0x8000;
    const OUTPUT: u64 = 0x9000;
    const INPUT: u64 = 0xa000;
    const MASKED: u16 = 0x1f80;
    const HOST: u16 = 0x5f9d;

    let comparisons = [
        (
            "comiss_bits",
            "vcomiss_reg_bits",
            "vcomiss_mem_bits",
            ScalarCompareMode::Signaling,
            ScalarWidth::W32,
            false,
        ),
        (
            "ucomiss_bits",
            "vucomiss_reg_bits",
            "vucomiss_mem_bits",
            ScalarCompareMode::Quiet,
            ScalarWidth::W32,
            true,
        ),
        (
            "comisd_bits",
            "vcomisd_reg_bits",
            "vcomisd_mem_bits",
            ScalarCompareMode::Signaling,
            ScalarWidth::W64,
            true,
        ),
        (
            "ucomisd_bits",
            "vucomisd_reg_bits",
            "vucomisd_mem_bits",
            ScalarCompareMode::Quiet,
            ScalarWidth::W64,
            false,
        ),
    ];
    let functions: Vec<_> = comparisons
        .into_iter()
        .flat_map(
            |(legacy, vex_register, vex_memory, mode, width, legacy_memory)| {
                [
                    (legacy, mode, width, legacy_memory, false),
                    (vex_register, mode, width, false, true),
                    (vex_memory, mode, width, true, true),
                ]
            },
        )
        .collect();
    let names: Vec<_> = functions.iter().map(|(name, ..)| *name).collect();
    let scratch = new_scratch();
    let fixture = build_masm_fixture("ir_scalar_compare", &names, &scratch);
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
    let exports = snapshot
        .pe_metadata(Cancellation::NEVER)
        .unwrap()
        .exports
        .unwrap();
    let python = env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into());
    let native_reference = r#"
import ctypes, json, struct, sys
function = getattr(ctypes.WinDLL(sys.argv[1]), sys.argv[2])
function.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
function.restype = None
results = []
for left, right, mxcsr in json.loads(sys.argv[3]):
    source = (ctypes.c_ubyte * 20).from_buffer_copy(struct.pack("<QQI", left, right, mxcsr))
    output = (ctypes.c_ubyte * 24)(*([0xa5] * 24))
    function(output, source)
    data = bytes(output)
    relation, status, saved, restored = struct.unpack_from("<IIII", data)
    flags = list(data[16:21])
    assert saved == restored
    assert (status ^ mxcsr) & ~0x3f == 0
    assert data[21:24] == bytes([0xa5] * 3)
    assert flags == [[1, 1, 1, 0, 0], [0, 1, 0, 0, 0], [0, 0, 1, 0, 0], [0, 0, 0, 0, 0]][relation]
    results.append([relation, status, flags])
print(json.dumps(results))
"#;

    let mut c_units = Vec::new();
    let mut replays = Vec::new();
    for (name, mode, width, from_memory, vex) in functions {
        let entry = u64::from(
            exports
                .entries
                .iter()
                .find(|entry| entry.names.iter().any(|export| export.text == name))
                .unwrap()
                .target_rva,
        );
        let ir = snapshot.lift_ir(entry, 64).unwrap();
        let ast = leaf_ast(&snapshot, &ir);
        let control_ops: Vec<_> = ir
            .instructions
            .iter()
            .filter_map(|row| match row.operation {
                Operation::LoadMxcsr { address } => {
                    Some((true, address.base, address.displacement))
                }
                Operation::StoreMxcsr { address } => {
                    Some((false, address.base, address.displacement))
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            control_ops,
            [
                (false, Some(Gpr::Rcx), 8),
                (true, Some(Gpr::Rdx), 16),
                (false, Some(Gpr::Rcx), 4),
                (true, Some(Gpr::Rcx), 8),
                (false, Some(Gpr::Rcx), 12),
            ],
            "{name}"
        );
        let comparisons: Vec<_> = ir
            .instructions
            .iter()
            .filter_map(|row| match &row.operation {
                Operation::ScalarCompare {
                    left,
                    right,
                    width,
                    mode,
                } => Some((*left, *right, *width, *mode)),
                _ => None,
            })
            .collect();
        let [(left, right, actual_width, actual_mode)] = comparisons.as_slice() else {
            panic!("expected one scalar compare instruction in {name}");
        };
        assert_eq!(
            (*left, *actual_width, *actual_mode),
            (Xmm::Xmm0, width, mode)
        );
        if from_memory {
            let ScalarLocation::Memory { address } = right else {
                panic!("expected a memory operand in {name}");
            };
            assert_eq!((address.base, address.displacement), (Some(Gpr::Rdx), 8));
        } else {
            assert!(matches!(
                right,
                ScalarLocation::Xmm {
                    register: Xmm::Xmm1
                }
            ));
        }

        let writes: Vec<_> = ir
            .instructions
            .iter()
            .filter_map(|row| match &row.operation {
                Operation::SetCondition {
                    destination,
                    condition,
                } => Some((*destination, *condition)),
                _ => None,
            })
            .collect();
        assert!(writes.iter().map(|(_, condition)| *condition).eq([
            Condition::Parity,
            Condition::Below,
            Condition::Equal,
            Condition::Overflow,
            Condition::Sign,
        ]));
        assert!(
            matches!(writes[0].0, Location::Register { register } if register.parent == Gpr::Rax && register.part == RegisterPart::Low8)
        );
        for (index, (destination, _)) in writes.into_iter().enumerate().skip(1) {
            let Location::Memory {
                address,
                width: Width::W8,
            } = destination
            else {
                panic!("expected a byte flag store in {name}");
            };
            assert_eq!(
                (address.base, address.displacement),
                (Some(Gpr::Rcx), 16 + index as u64)
            );
        }
        let branches: Vec<_> = ir
            .instructions
            .iter()
            .filter_map(|row| match row.operation {
                Operation::Branch { condition, .. } => Some((row.source.va, condition)),
                _ => None,
            })
            .collect();
        assert!(branches.iter().map(|(_, condition)| *condition).eq([
            Condition::Parity,
            Condition::Below,
            Condition::Equal
        ]));

        let (fraction, bias, sign) = if width == ScalarWidth::W32 {
            (23, 127u64, 1u64 << 31)
        } else {
            (52, 1023u64, 1u64 << 63)
        };
        let one = bias << fraction;
        let infinity = (bias * 2 + 1) << fraction;
        let maximum = infinity - 1;
        let minimum = 1u64 << fraction;
        let quiet = minimum >> 1;
        let (qa, qb) = (infinity | quiet | 0x123, sign | infinity | quiet | 0x456);
        let (sa, sb) = (infinity | 0x234, sign | infinity | 0x567);
        let mut cases = Vec::new();
        cases.extend(
            [
                (0, 0),
                (0, sign),
                (sign, 0),
                (sign, sign),
                (one, one),
                (one, one + 1),
                (one + 1, one),
                (sign | one, one),
                (one, sign | one),
                (sign | one, sign | (one + 1)),
                (infinity, infinity),
                (sign | infinity, sign | infinity),
                (infinity, sign | infinity),
                (sign | infinity, infinity),
                (maximum, infinity),
                (sign | infinity, sign | maximum),
                (minimum, minimum),
                (minimum, minimum - 1),
            ]
            .map(|(left, right)| (left, right, MASKED)),
        );
        for control in [0, 0x40, 0x8000, 0x8040] {
            cases.extend(
                [
                    (1, 0),
                    (0, 1),
                    (sign | 1, 0),
                    (0, sign | 1),
                    (sign | 1, 1),
                    (minimum, minimum - 1),
                    (1, 1),
                    (infinity, 1),
                ]
                .map(|(left, right)| (left, right, MASKED | control)),
            );
        }
        cases.extend(
            [
                (qa, one),
                (one, qb),
                (sa, one),
                (one, sb),
                (qa, qb),
                (sa, sb),
                (qa, sb),
                (sa, qb),
                (qa, 1),
                (1, qb),
                (sa, 1),
                (1, sb),
            ]
            .map(|(left, right)| (left, right, MASKED)),
        );
        for rounding in 0..4u16 {
            cases.extend(
                [(sign, 0), (one, one + 1), (infinity, maximum)]
                    .map(|(left, right)| (left, right, MASKED | (rounding << 13))),
            );
        }
        cases.extend([
            (one, one, MASKED | 0x0d),
            (one, one + 1, MASKED | 0x24),
            (qa, one, MASKED | 0x38),
            (1, 0, MASKED | 0x05),
        ]);

        if vex && !std::is_x86_feature_detected!("avx") {
            eprintln!("NOT RUN: native {name} comparison (AVX unavailable)");
            continue;
        }
        let request = serde_json::to_string(&cases).unwrap();
        let native = checked_output(
            Command::new(&python)
                .args(["-I", "-c", native_reference])
                .arg(&fixture)
                .arg(name)
                .arg(&request),
        );
        let observed: Vec<(usize, u16, [u8; 5])> = serde_json::from_slice(&native.stdout).unwrap();
        c_units.push(rendered_fixture_unit(&snapshot, entry, name));
        replays.push(LegacyScalarReplay {
            name,
            request: Some(request),
            cases: observed.len(),
            output: native.stdout,
        });
        assert_eq!(observed.len(), cases.len());
        let mut routes = [0; 4];
        for ((left, right, mxcsr), (relation, status, flags)) in cases.iter().copied().zip(observed)
        {
            routes[relation] += 1;
            let mut packet = left.to_le_bytes().to_vec();
            packet.extend_from_slice(&right.to_le_bytes());
            packet.extend_from_slice(&u32::from(mxcsr).to_le_bytes());
            let state = || {
                let mut machine = Machine::default();
                machine
                    .map_memory(STACK, 0x30_0000u64.to_le_bytes().to_vec(), false)
                    .unwrap();
                machine.map_memory(OUTPUT, vec![0xa5; 24], true).unwrap();
                machine.map_memory(INPUT, packet.clone(), false).unwrap();
                machine.set_register(Gpr::Rsp, STACK);
                machine.set_register(Gpr::Rcx, OUTPUT);
                machine.set_register(Gpr::Rdx, INPUT);
                machine.set_mxcsr(HOST);
                machine
            };
            let details = format!("{name}({left:#x}, {right:#x}, {mxcsr:#x})");
            let run = compare_leaf(&ast, &ir, 64, state)
                .unwrap_or_else(|error| panic!("{details}: {error}"));
            let expected_edges = branches
                .iter()
                .enumerate()
                .take((relation + 1).min(branches.len()))
                .map(|(index, &(address, _))| (address, index == relation));
            assert!(
                run.branches
                    .iter()
                    .map(|branch| (branch.source_va, branch.taken))
                    .eq(expected_edges),
                "{details}"
            );
            let result = run.machine;
            assert_eq!(
                result.read_memory(OUTPUT, Width::W32).unwrap(),
                relation as u64,
                "{details}"
            );
            assert_eq!(
                result.read_memory(OUTPUT + 4, Width::W32).unwrap(),
                u64::from(status),
                "{details}"
            );
            assert_eq!(
                result.read_memory(OUTPUT + 8, Width::W32).unwrap(),
                u64::from(HOST)
            );
            assert_eq!(
                result.read_memory(OUTPUT + 12, Width::W32).unwrap(),
                u64::from(HOST)
            );
            assert_eq!(result.mxcsr(), HOST);
            for (index, bit) in flags.into_iter().enumerate() {
                assert_eq!(
                    result
                        .read_memory(OUTPUT + 16 + index as u64, Width::W8)
                        .unwrap(),
                    u64::from(bit),
                    "{details}: flag byte {index}"
                );
            }
            assert_eq!(
                result.flags,
                Flags {
                    carry: Some(flags[1] != 0),
                    parity: Some(flags[0] != 0),
                    zero: Some(flags[2] != 0),
                    overflow: Some(false),
                    sign: Some(false),
                    auxiliary: Some(false),
                },
                "{details}"
            );
            for offset in 21..24 {
                assert_eq!(
                    result.read_memory(OUTPUT + offset, Width::W8).unwrap(),
                    0xa5
                );
            }
        }
        assert_eq!(routes, [13, 16, 27, 22]);
        println!(
            "{name}: {} native branch, EFLAGS and MXCSR comparisons",
            cases.len()
        );
    }
    compare_legacy_scalar_replays(&scratch, &python, native_reference, &c_units, &replays);
}

#[test]
#[ignore = "requires the MSVC x64 assembler and Windows Python"]
fn win64_scalar_conversions_match_bits_and_mxcsr_masm() {
    use aletheia_core::cancellation::Cancellation;
    use aletheia_core::ir::{Location, ScalarLocation, ScalarWidth, Xmm};

    const STACK: u64 = 0x8000;
    const OUTPUT: u64 = 0x9000;
    const INPUT: u64 = 0xa000;
    const HOST: u16 = 0x5f9d;
    const XMM0_SEED: u128 = 0x0123_4567_89ab_cdef_fedc_ba98_7654_3210;

    let forms = [
        ("i32_f32", false),
        ("i64_f32", true),
        ("i32_f64", true),
        ("i64_f64", false),
        ("f32_i32", false),
        ("f32_i64", true),
        ("f32_i32_trunc", true),
        ("f32_i64_trunc", false),
        ("f64_i32", true),
        ("f64_i64", false),
        ("f64_i32_trunc", false),
        ("f64_i64_trunc", true),
        ("f32_f64", false),
        ("f64_f32", true),
    ];
    let names = forms.map(|(name, _)| name);
    let scratch = new_scratch();
    let fixture = build_masm_fixture("ir_scalar_conversions", &names, &scratch);
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
    let exports = snapshot
        .pe_metadata(Cancellation::NEVER)
        .unwrap()
        .exports
        .unwrap();
    let python = env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into());
    let native_reference = r#"
# Raw scalar conversion fixture replay.
import ctypes, json, struct, sys
name = sys.argv[2]
src, dst, *_ = name.split("_")
width, output_size = int(src[1:]), int(dst[1:]) // 8
base = 0x1f80
controls = [base | (rounding << 13) for rounding in range(4)]
rows = []
def add(patterns, modes):
    rows.extend((bits, mxcsr) for mxcsr in modes for bits in patterns)
if src[0] == "i":
    limit = 1 << (width - 1)
    values = [0, 1, -1, 2, -2, 3, -3, limit - 1, -limit, -limit + 1]
    for precision in (24, 53):
        if precision < width - 1:
            edge = 1 << precision
            for value in range(edge - 1, edge + 4):
                values.extend([value, -value])
    input_mask = (1 << width) - 1
    add([value & input_mask for value in values], controls)
    add([values[-1] & input_mask], [base | 0x0d, base | 0x8040])
else:
    fraction, bias = (23, 127) if width == 32 else (52, 1023)
    sign = 1 << (width - 1)
    power = lambda exponent: (bias + exponent) << fraction
    one, two, half = power(0), power(1), power(-1)
    one_half, two_half = one | (1 << (fraction - 1)), two | (1 << (fraction - 2))
    infinity = (2 * bias + 1) << fraction
    maximum = infinity - 1
    min_normal = 1 << fraction
    quiet = min_normal >> 1
    add([0, sign, one, sign | one, half - 1, half, half + 1, sign | half,
         one_half, sign | one_half, two_half, sign | two_half], controls)
    add([infinity, sign | infinity, infinity | quiet | 0x123, sign | infinity | quiet | 0x456,
         infinity | 0x234, sign | infinity | 0x567], controls)
    add([1, sign | 1, min_normal - 1, sign | (min_normal - 1), min_normal],
        [base, base | 0x40, base | 0x8000, base | 0x8040])
    add([half, infinity | 0x234, 1], [base | 0x0d])
    if dst[0] == "i":
        bound = power(int(dst[1:]) - 1)
        add([bound - 1, bound, bound + 1, sign | (bound - 1), sign | bound,
             sign | (bound + 1), maximum, sign | maximum], controls)
    elif width == 64:
        f64 = lambda value: struct.unpack("<Q", struct.pack("<d", float.fromhex(value)))[0]
        rounding_tie = f64("0x1.000001p0")
        min_f32 = power(-149)
        half_min_f32 = power(-150)
        normal_boundary = f64("0x1.fffffep-127")
        overflow_tie = f64("0x1.ffffffp127")
        add([rounding_tie - 1, rounding_tie, rounding_tie + 1, sign | rounding_tie,
             f64("0x1.fffffep127"), overflow_tie - 1, overflow_tie, overflow_tie + 1,
             sign | overflow_tie, maximum], controls)
        add([min_f32, half_min_f32 - 1, half_min_f32, half_min_f32 + 1, sign | half_min_f32,
             normal_boundary - 1, normal_boundary, normal_boundary + 1],
            controls + [control | 0x8000 for control in controls])
    else:
        add([maximum, sign | maximum], controls)
if width == 32:
    rows = [(bits | 0xa5a5a5a500000000, mxcsr) for bits, mxcsr in rows]

function = getattr(ctypes.WinDLL(sys.argv[1]), name)
function.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
function.restype = None
results = []
for bits, mxcsr in rows:
    source = (ctypes.c_ubyte * 12).from_buffer_copy(struct.pack("<QI", bits, mxcsr))
    output = (ctypes.c_ubyte * 20)(*([0xa5] * 20))
    function(output, source)
    data = bytes(output)
    status, saved, restored = struct.unpack_from("<III", data, 8)
    assert saved == restored
    assert (status ^ mxcsr) & ~0x3f == 0
    if output_size == 4:
        assert data[4:8] == bytes([0xa5] * 4)
    results.append([bits, mxcsr, int.from_bytes(data[:output_size], "little"), status])
print(json.dumps(results))
"#;

    let mut c_units = Vec::new();
    let mut replays = Vec::new();
    for (name, from_memory) in forms {
        let mut kinds = name.split('_');
        let input_name = kinds.next().unwrap();
        let output_name = kinds.next().unwrap();
        let truncate = kinds.next().is_some();
        let data_width = |kind: &str| {
            if kind.ends_with("32") {
                Width::W32
            } else {
                Width::W64
            }
        };
        let scalar_width = |kind: &str| {
            if kind.ends_with("32") {
                ScalarWidth::W32
            } else {
                ScalarWidth::W64
            }
        };
        let output_width = data_width(output_name);
        let native = checked_output(
            Command::new(&python)
                .args(["-I", "-c", native_reference])
                .arg(&fixture)
                .arg(name),
        );
        let observed: Vec<(u64, u16, u64, u16)> = serde_json::from_slice(&native.stdout).unwrap();
        assert!(observed.len() >= 80, "{name}");

        let entry = u64::from(
            exports
                .entries
                .iter()
                .find(|entry| entry.names.iter().any(|export| export.text == name))
                .unwrap()
                .target_rva,
        );
        c_units.push(rendered_fixture_unit(&snapshot, entry, name));
        replays.push(LegacyScalarReplay {
            name,
            request: None,
            cases: observed.len(),
            output: native.stdout,
        });
        let ir = snapshot.lift_ir(entry, 64).unwrap();
        let ast = leaf_ast(&snapshot, &ir);
        let conversions: Vec<_> = ir
            .instructions
            .iter()
            .filter_map(|row| match &row.operation {
                Operation::SignedToScalar { .. }
                | Operation::ScalarToSigned { .. }
                | Operation::ConvertScalar { .. } => Some(&row.operation),
                _ => None,
            })
            .collect();
        let [conversion] = conversions.as_slice() else {
            panic!("expected one conversion in {name}");
        };
        let check_scalar_source = |source: ScalarLocation| {
            if from_memory {
                assert!(
                    matches!(source, ScalarLocation::Memory { address } if address.base == Some(Gpr::Rdx) && address.displacement == 0)
                );
            } else {
                assert!(matches!(
                    source,
                    ScalarLocation::Xmm {
                        register: Xmm::Xmm1
                    }
                ));
            }
        };
        match conversion {
            Operation::SignedToScalar {
                destination,
                source,
                width,
            } if input_name.starts_with('i') => {
                assert_eq!(
                    (*destination, *width),
                    (Xmm::Xmm0, scalar_width(output_name))
                );
                assert_eq!(source.width(), data_width(input_name));
                if from_memory {
                    assert!(
                        matches!(source, Location::Memory { address, .. } if address.base == Some(Gpr::Rdx) && address.displacement == 0)
                    );
                } else {
                    assert!(
                        matches!(source, Location::Register { register } if register.parent == Gpr::R8)
                    );
                }
            }
            Operation::ScalarToSigned {
                destination,
                source,
                width,
                truncate: actual,
            } if output_name.starts_with('i') => {
                assert_eq!(
                    (
                        destination.parent,
                        destination.part.width(),
                        *width,
                        *actual
                    ),
                    (Gpr::Rax, output_width, scalar_width(input_name), truncate)
                );
                check_scalar_source(*source);
            }
            Operation::ConvertScalar {
                destination,
                source,
                from,
                to,
                merge: None,
            } if input_name.starts_with('f') && output_name.starts_with('f') => {
                assert_eq!(
                    (*destination, *from, *to),
                    (
                        Xmm::Xmm0,
                        scalar_width(input_name),
                        scalar_width(output_name)
                    )
                );
                check_scalar_source(*source);
            }
            _ => panic!("unexpected conversion in {name}: {conversion:?}"),
        }

        for (operand, mxcsr, bits, status) in observed.iter().copied() {
            let mut packet = operand.to_le_bytes().to_vec();
            packet.extend_from_slice(&u32::from(mxcsr).to_le_bytes());
            let state = || {
                let mut machine = Machine::default();
                machine
                    .map_memory(STACK, 0x30_0000u64.to_le_bytes().to_vec(), false)
                    .unwrap();
                machine.map_memory(OUTPUT, vec![0xa5; 20], true).unwrap();
                machine.map_memory(INPUT, packet.clone(), false).unwrap();
                machine.set_register(Gpr::Rsp, STACK);
                machine.set_register(Gpr::Rcx, OUTPUT);
                machine.set_register(Gpr::Rdx, INPUT);
                machine.set_register(Gpr::Rax, 0xa5a5_5a5a_fedc_3210);
                machine.set_xmm(Xmm::Xmm0, XMM0_SEED);
                machine.set_mxcsr(HOST);
                machine
            };
            let details = format!("{name}({operand:#x}, {mxcsr:#x})");
            let result = compare_leaf(&ast, &ir, 64, state)
                .unwrap_or_else(|error| panic!("{details}: {error}"))
                .machine;
            assert_eq!(
                result.read_memory(OUTPUT, output_width).unwrap(),
                bits,
                "{details}"
            );
            if output_name.starts_with('i') {
                assert_eq!(result.register(Gpr::Rax), bits, "{details}");
                assert_eq!(result.xmm(Xmm::Xmm0), XMM0_SEED, "{details}");
            } else {
                let preserve = !u128::from(output_width.mask());
                assert_eq!(
                    result.xmm(Xmm::Xmm0),
                    (XMM0_SEED & preserve) | u128::from(bits),
                    "{details}"
                );
            }
            assert_eq!(
                result.read_memory(OUTPUT + 8, Width::W32).unwrap(),
                u64::from(status),
                "{details}"
            );
            assert_eq!(
                result.read_memory(OUTPUT + 12, Width::W32).unwrap(),
                u64::from(HOST)
            );
            assert_eq!(
                result.read_memory(OUTPUT + 16, Width::W32).unwrap(),
                u64::from(HOST)
            );
            assert_eq!(result.mxcsr(), HOST);
            if output_width == Width::W32 {
                assert_eq!(
                    result.read_memory(OUTPUT + 4, Width::W32).unwrap(),
                    0xa5a5_a5a5
                );
            }
        }
        println!(
            "{name}: {} exact native conversion and MXCSR comparisons",
            observed.len()
        );
    }
    compare_legacy_scalar_replays(&scratch, &python, native_reference, &c_units, &replays);
}

#[test]
#[ignore = "requires the MSVC x64 assembler and Windows Python"]
fn win64_scalar_sqrt_and_selection_match_bits_and_mxcsr_masm() {
    use aletheia_core::cancellation::Cancellation;
    use aletheia_core::ir::{ScalarLocation, ScalarOperator, ScalarWidth, Xmm};

    const STACK: u64 = 0x8000;
    const OUTPUT: u64 = 0x9000;
    const INPUT: u64 = 0xa000;
    const HOST: u16 = 0x5f9d;
    const XMM0_SEED: u128 = 0x0123_4567_89ab_cdef_fedc_ba98_7654_3210;

    let forms = [
        ("sqrt_f32", ScalarWidth::W32, None, false),
        ("sqrt_f64", ScalarWidth::W64, None, true),
        (
            "min_f32",
            ScalarWidth::W32,
            Some(ScalarOperator::Minimum),
            false,
        ),
        (
            "min_f64",
            ScalarWidth::W64,
            Some(ScalarOperator::Minimum),
            true,
        ),
        (
            "max_f32",
            ScalarWidth::W32,
            Some(ScalarOperator::Maximum),
            true,
        ),
        (
            "max_f64",
            ScalarWidth::W64,
            Some(ScalarOperator::Maximum),
            false,
        ),
    ];
    let names = forms.map(|(name, ..)| name);
    let scratch = new_scratch();
    let fixture = build_masm_fixture("ir_scalar_selection", &names, &scratch);
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
    let exports = snapshot
        .pe_metadata(Cancellation::NEVER)
        .unwrap()
        .exports
        .unwrap();
    let python = env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into());
    let native_reference = r#"
# Raw scalar square root and selection fixture replay.
import ctypes, json, struct, sys
name = sys.argv[2]
operation, form = name.split("_")
width = int(form[1:])
fraction, bias = (23, 127) if width == 32 else (52, 1023)
sign = 1 << (width - 1)
power = lambda exponent: (bias + exponent) << fraction
one, two, four = power(0), power(1), power(2)
nine = power(3) | (1 << (fraction - 3))
infinity = (2 * bias + 1) << fraction
maximum, minimum = infinity - 1, 1 << fraction
quiet = minimum >> 1
qa, qb = infinity | quiet | 0x123, sign | infinity | quiet | 0x456
sa, sb = infinity | 0x234, sign | infinity | 0x567
base = 0x1f80
roundings = [base | (index << 13) for index in range(4)]
denormal_modes = [base, base | 0x40, base | 0x8000, base | 0x8040]
rows = []
def add(pairs, modes):
    rows.extend((left, right, mxcsr) for mxcsr in modes for left, right in pairs)
if operation == "sqrt":
    def unary(values, modes):
        add([(bits, 0) for bits in values], modes)
    unary([0, sign, one, two, one + 1, four - 1, four, four + 1, nine, minimum,
           maximum, sign | one, sign | four, infinity, sign | infinity, qa, qb, sa, sb], roundings)
    unary([1, 2, 3, minimum - 1, sign | 1, sign | (minimum - 1)], denormal_modes)
    unary([one, two, sa], [base | 0x0d])
else:
    add([(0, 0), (0, sign), (sign, 0), (sign, sign), (one, one), (one, two), (two, one),
         (sign | one, one), (one, sign | one), (sign | one, sign | two), (sign | two, sign | one),
         (maximum, infinity), (infinity, maximum), (sign | infinity, sign | maximum),
         (sign | maximum, sign | infinity), (infinity, infinity), (sign | infinity, infinity),
         (infinity, sign | infinity)], roundings)
    add([(1, 1), (1, 0), (0, 1), (sign | 1, 0), (0, sign | 1), (sign | 1, 1),
         (minimum, minimum - 1), (qa, 1), (qa, sign | 1), (1, qa), (sign | 1, qa),
         (sa, 1), (sign | 1, sa)], denormal_modes)
    add([(qa, one), (one, qb), (sa, one), (one, sb), (qa, qb), (sa, sb),
         (qa, sb), (sa, qb)], [base])
    add([(qa, 1), (qb, sb), (0, sign)], [base | 0x0d])
if width == 32:
    rows = [(left | 0xa5a5a5a500000000, right | 0x5a5a5a5a00000000, mxcsr)
            for left, right, mxcsr in rows]

function = getattr(ctypes.WinDLL(sys.argv[1]), name)
function.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
function.restype = None
results = []
for left, right, mxcsr in rows:
    source = (ctypes.c_ubyte * 20).from_buffer_copy(struct.pack("<QQI", left, right, mxcsr))
    output = (ctypes.c_ubyte * 20)(*([0xa5] * 20))
    function(output, source)
    data = bytes(output)
    status, saved, restored = struct.unpack_from("<III", data, 8)
    assert saved == restored
    assert (status ^ mxcsr) & ~0x3f == 0
    if width == 32:
        assert data[4:8] == bytes([0xa5] * 4)
    results.append([left, right, mxcsr, int.from_bytes(data[:width // 8], "little"), status])
print(json.dumps(results))
"#;

    let mut c_units = Vec::new();
    let mut replays = Vec::new();
    for (name, width, operator, from_memory) in forms {
        let entry = u64::from(
            exports
                .entries
                .iter()
                .find(|entry| entry.names.iter().any(|export| export.text == name))
                .unwrap()
                .target_rva,
        );
        let ir = snapshot.lift_ir(entry, 64).unwrap();
        let ast = leaf_ast(&snapshot, &ir);
        let operations: Vec<_> = ir
            .instructions
            .iter()
            .filter_map(|row| match row.operation {
                Operation::ScalarSqrt {
                    destination,
                    source,
                    width,
                } => Some((destination, source, width, None)),
                Operation::ScalarArithmetic {
                    destination,
                    source,
                    width,
                    operator,
                } => Some((destination, source, width, Some(operator))),
                _ => None,
            })
            .collect();
        let [(destination, source, actual_width, actual_operator)] = operations.as_slice() else {
            panic!("expected one square root or selection operation in {name}");
        };
        assert_eq!(
            (*destination, *actual_width, *actual_operator),
            (Xmm::Xmm0, width, operator)
        );
        if from_memory {
            let ScalarLocation::Memory { address } = source else {
                panic!("expected a memory operand in {name}");
            };
            assert_eq!(
                (address.base, address.displacement),
                (Some(Gpr::Rdx), if operator.is_none() { 0 } else { 8 })
            );
        } else {
            assert!(matches!(
                source,
                ScalarLocation::Xmm {
                    register: Xmm::Xmm1
                }
            ));
        }

        let native = checked_output(
            Command::new(&python)
                .args(["-I", "-c", native_reference])
                .arg(&fixture)
                .arg(name),
        );
        let observed: Vec<(u64, u64, u16, u64, u16)> =
            serde_json::from_slice(&native.stdout).unwrap();
        c_units.push(rendered_fixture_unit(&snapshot, entry, name));
        replays.push(LegacyScalarReplay {
            name,
            request: None,
            cases: observed.len(),
            output: native.stdout,
        });
        assert_eq!(
            observed.len(),
            if operator.is_none() { 103 } else { 135 },
            "{name}"
        );
        let output_width = width.width();
        let preserved = if operator.is_none() {
            XMM0_SEED & !u128::from(output_width.mask())
        } else {
            0
        };
        for (left, right, mxcsr, bits, status) in observed.iter().copied() {
            let mut packet = left.to_le_bytes().to_vec();
            packet.extend_from_slice(&right.to_le_bytes());
            packet.extend_from_slice(&u32::from(mxcsr).to_le_bytes());
            let state = || {
                let mut machine = Machine::default();
                machine
                    .map_memory(STACK, 0x30_0000u64.to_le_bytes().to_vec(), false)
                    .unwrap();
                machine.map_memory(OUTPUT, vec![0xa5; 20], true).unwrap();
                machine.map_memory(INPUT, packet.clone(), false).unwrap();
                machine.set_register(Gpr::Rsp, STACK);
                machine.set_register(Gpr::Rcx, OUTPUT);
                machine.set_register(Gpr::Rdx, INPUT);
                machine.set_xmm(Xmm::Xmm0, XMM0_SEED);
                machine.set_mxcsr(HOST);
                machine
            };
            let details = format!("{name}({left:#x}, {right:#x}, {mxcsr:#x})");
            let result = compare_leaf(&ast, &ir, 64, state)
                .unwrap_or_else(|error| panic!("{details}: {error}"))
                .machine;
            assert_eq!(
                result.read_memory(OUTPUT, output_width).unwrap(),
                bits,
                "{details}"
            );
            assert_eq!(
                result.xmm(Xmm::Xmm0),
                preserved | u128::from(bits),
                "{details}"
            );
            assert_eq!(
                result.read_memory(OUTPUT + 8, Width::W32).unwrap(),
                u64::from(status),
                "{details}"
            );
            assert_eq!(
                result.read_memory(OUTPUT + 12, Width::W32).unwrap(),
                u64::from(HOST)
            );
            assert_eq!(
                result.read_memory(OUTPUT + 16, Width::W32).unwrap(),
                u64::from(HOST)
            );
            assert_eq!(result.mxcsr(), HOST);
            if output_width == Width::W32 {
                assert_eq!(
                    result.read_memory(OUTPUT + 4, Width::W32).unwrap(),
                    0xa5a5_a5a5
                );
            }
        }
        println!(
            "{name}: {} exact native result and MXCSR comparisons",
            observed.len()
        );
    }
    compare_legacy_scalar_replays(&scratch, &python, native_reference, &c_units, &replays);
}

#[test]
#[ignore = "requires the MSVC x64 assembler, FMA, and Windows Python"]
fn win64_fma3_matches_masm() {
    use aletheia_core::cancellation::Cancellation;
    use aletheia_core::ir::{FmaOperator, FmaOrder, PackedLocation, ScalarWidth, VectorWidth, Xmm};

    const STACK: u64 = 0x8000;
    const INPUT: u64 = 0xa000;
    const OUTPUT: u64 = 0x9000;
    let families = [
        ("vfmadd", FmaOperator::MultiplyAdd, true),
        ("vfmsub", FmaOperator::MultiplySubtract, true),
        ("vfnmadd", FmaOperator::NegativeMultiplyAdd, true),
        ("vfnmsub", FmaOperator::NegativeMultiplySubtract, true),
        ("vfmaddsub", FmaOperator::MultiplyAddSubtract, false),
        ("vfmsubadd", FmaOperator::MultiplySubtractAdd, false),
    ];
    let orders = [
        ("132", FmaOrder::Order132),
        ("213", FmaOrder::Order213),
        ("231", FmaOrder::Order231),
    ];
    let shapes = [
        ("ss", ScalarWidth::W32, None),
        ("sd", ScalarWidth::W64, None),
        ("ps128", ScalarWidth::W32, Some(VectorWidth::W128)),
        ("pd128", ScalarWidth::W64, Some(VectorWidth::W128)),
        ("ps256", ScalarWidth::W32, Some(VectorWidth::W256)),
        ("pd256", ScalarWidth::W64, Some(VectorWidth::W256)),
    ];
    let mut forms = Vec::new();
    for (family, operator, scalar) in families {
        for (digits, order) in orders {
            for (suffix, element_width, vector_width) in shapes {
                if !scalar && vector_width.is_none() {
                    continue;
                }
                for (operand, memory) in [("reg", false), ("mem", true)] {
                    forms.push((
                        format!("{family}{digits}{suffix}_{operand}"),
                        operator,
                        order,
                        element_width,
                        vector_width,
                        memory,
                    ));
                }
            }
        }
    }
    let names: Vec<_> = forms.iter().map(|(name, ..)| name.as_str()).collect();
    let scratch = new_scratch();
    let fixture = build_masm_fixture("ir_fma3", &names, &scratch);
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
    let exports = snapshot
        .pe_metadata(Cancellation::NEVER)
        .unwrap()
        .exports
        .unwrap();
    let operands = |element_width: ScalarWidth, vector_width: Option<VectorWidth>| {
        let (fraction, bias, sign) = match element_width {
            ScalarWidth::W32 => (23, 127u64, 1u64 << 31),
            ScalarWidth::W64 => (52, 1023u64, 1u64 << 63),
        };
        let one = bias << fraction;
        let two = (bias + 1) << fraction;
        let half = (bias - 1) << fraction;
        let minimum = 1 << fraction;
        let infinity = (bias * 2 + 1) << fraction;
        let maximum = infinity - 1;
        let quiet = 1 << (fraction - 1);
        let qa = infinity | quiet | 0x123;
        let qb = sign | infinity | quiet | 0x456;
        let sa = infinity | 0x789;
        let sb = sign | infinity | 0xabc;
        let templates = [
            [one, two, two | quiet],
            [one + 1, one - 2, sign | one],
            [one + 1, sign | one, one - 2],
            [sign | one, one + 1, one - 2],
            [maximum, two, sign | maximum],
            [one, infinity, sign | infinity],
            [infinity, 0, qa],
            [qa, qb, sa],
            [one, qa, qb],
            [qa, sa, sb],
            [minimum, half, 1],
            [1, one, sign | 1],
            [0, sign, 0],
            [sign, sign, sign],
            [one, one, (bias - fraction - 1) << fraction],
            [infinity, 1, infinity],
        ];
        let bytes = (element_width.width().bits() / 8) as usize;
        let lanes = vector_width.map_or(1, |width| usize::from(width.bytes()) / bytes);
        let mut packets = Vec::new();
        for control in [0, 0x2000, 0x4000, 0x6000, 0x40, 0x8000, 0x8040, 0x20] {
            for offset in 0..templates.len() {
                let mut packet = vec![0x96; 116];
                for lane in 0..lanes {
                    let triple = templates[(offset + lane * 5) % templates.len()];
                    for (operand, value) in [0, 32, 65].into_iter().zip(triple) {
                        let index = operand + lane * bytes;
                        packet[index..index + bytes].copy_from_slice(&value.to_le_bytes()[..bytes]);
                    }
                }
                packet[112..116].copy_from_slice(&(0x1f80u32 | control).to_le_bytes());
                packets.push(packet);
            }
        }
        packets
    };
    let input_sets: Vec<_> = shapes
        .into_iter()
        .map(|(_, element, vector)| operands(element, vector))
        .collect();
    let shape_index = |element, vector| {
        shapes
            .iter()
            .position(|(_, e, v)| (*e, *v) == (element, vector))
            .unwrap()
    };
    let input = scratch.join("native-inputs.json");
    let requests: Vec<_> = forms
        .iter()
        .map(|(name, _, _, element, vector, _)| (name, shape_index(*element, *vector)))
        .collect();
    fs::write(
        &input,
        serde_json::to_vec(&(&requests, &input_sets)).unwrap(),
    )
    .unwrap();
    let observe = |binary: &Path| {
        let python = env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into());
        let report = checked_output(
            Command::new(python)
                .args([
                    "-I",
                    "-c",
                    r#"
import ctypes, json, sys
dll = ctypes.WinDLL(sys.argv[1])
with open(sys.argv[2], encoding='utf-8') as file:
    requests, input_sets = json.load(file)
results = {}
for name, shape in requests:
    function = getattr(dll, name)
    function.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    function.restype = None
    results[name] = []
    for data in input_sets[shape]:
        source = (ctypes.c_ubyte * 116)(*data)
        output = (ctypes.c_ubyte * 48)(*([0xa5] * 48))
        function(output, source)
        results[name].append(list(output))
print(json.dumps(results))
"#,
                ])
                .arg(binary)
                .arg(&input),
        );
        serde_json::from_slice::<std::collections::BTreeMap<String, Vec<Vec<u8>>>>(&report.stdout)
            .unwrap()
    };
    let native = if std::is_x86_feature_detected!("fma") {
        observe(&fixture)
    } else {
        eprintln!("NOT RUN: native FMA3 result records (FMA unavailable)");
        std::collections::BTreeMap::new()
    };
    assert_eq!(forms.len(), 192);
    let mut c_units = Vec::new();
    for (name, operator, order, element_width, vector_width, memory) in forms {
        let entry = exports
            .entries
            .iter()
            .find(|entry| entry.names.iter().any(|export| export.text == name))
            .unwrap()
            .target_rva;
        let ir = snapshot.lift_ir(u64::from(entry), 64).unwrap();
        let ast = leaf_ast(&snapshot, &ir);
        assert!(ir.warnings.is_empty(), "{name}: {:?}", ir.warnings);
        let rows: Vec<_> = ir
            .instructions
            .iter()
            .filter_map(|row| match row.operation {
                Operation::FusedMultiplyAdd {
                    destination,
                    second,
                    third,
                    order,
                    operator,
                    element_width,
                    vector_width,
                } => Some((
                    destination,
                    second,
                    third,
                    order,
                    operator,
                    element_width,
                    vector_width,
                )),
                _ => None,
            })
            .collect();
        let [(destination, second, third, actual_order, actual_operator, element, vector)] =
            rows.as_slice()
        else {
            panic!("expected one FMA instruction in {name}");
        };
        assert_eq!(
            (
                *destination,
                *second,
                *actual_order,
                *actual_operator,
                *element,
                *vector
            ),
            (
                Xmm::Xmm0,
                Xmm::Xmm1,
                order,
                operator,
                element_width,
                vector_width
            )
        );
        if memory {
            let PackedLocation::Memory { address } = third else {
                panic!("expected memory in {name}");
            };
            assert_eq!((address.base, address.displacement), (Some(Gpr::Rdx), 65));
        } else {
            assert_eq!(
                *third,
                PackedLocation::Register {
                    register: Xmm::Xmm2
                }
            );
        }
        c_units.push(rendered_fixture_unit(&snapshot, u64::from(entry), &name));
        let Some(observed) = native.get(&name) else {
            continue;
        };
        let packets = &input_sets[shape_index(element_width, vector_width)];
        assert_eq!(packets.len(), observed.len());
        for (index, (packet, actual)) in packets.iter().zip(observed).enumerate() {
            if vector_width != Some(VectorWidth::W256) {
                assert_eq!(&actual[16..32], &[0; 16], "{name}");
            }
            if vector_width.is_none() {
                let bytes = (element_width.width().bits() / 8) as usize;
                assert_eq!(&actual[bytes..16], &packet[bytes..16], "{name}");
            }
            assert_eq!(&actual[36..40], &[1, 0, 1, 0xa5], "{name}");
            assert_eq!(&actual[40..44], &actual[44..48], "{name}");
            let state = || {
                let mut model = Machine::default();
                model
                    .map_memory(STACK, 0x30_0000u64.to_le_bytes().to_vec(), false)
                    .unwrap();
                // The packed memory and YMM load paths both cross the boundary.
                let split = if vector_width.is_some() || !memory {
                    76
                } else {
                    100
                };
                model
                    .map_memory(INPUT, packet[..split].to_vec(), false)
                    .unwrap();
                model
                    .map_memory(INPUT + split as u64, packet[split..].to_vec(), false)
                    .unwrap();
                model.map_memory(OUTPUT, vec![0xa5; 48], true).unwrap();
                model.set_register(Gpr::Rsp, STACK);
                model.set_register(Gpr::Rdx, INPUT);
                model.set_register(Gpr::Rcx, OUTPUT);
                model.set_mxcsr(u16::from_le_bytes(actual[40..42].try_into().unwrap()));
                model
            };
            let result = compare_leaf(&ast, &ir, 64, state).unwrap().machine;
            let found: Vec<_> = (0..48)
                .map(|byte| result.read_memory(OUTPUT + byte, Width::W8).unwrap() as u8)
                .collect();
            assert_eq!(&found, actual, "{name} native record {index}");
        }
        println!(
            "{name}: {} native FMA3 result and MXCSR records",
            observed.len()
        );
    }
    if !native.is_empty() {
        let comparisons: usize = native.values().map(Vec::len).sum();
        assert_eq!(comparisons, 24_576);
        for (level, rebuilt) in build_vector_float_replays(&scratch, &c_units) {
            assert_vector_records(&observe(&rebuilt), &native, level);
            println!("192 FMA3 exports at {level}: {comparisons} recompiled C comparisons");
        }
    }
}

#[test]
#[ignore = "requires the MSVC x64 assembler, AVX, and Windows Python"]
fn win64_float_mask_comparisons_match_masm() {
    use aletheia_core::cancellation::Cancellation;
    use aletheia_core::ir::{PackedLocation, ScalarWidth, VectorWidth, Xmm};

    const STACK: u64 = 0x8000;
    const INPUT: u64 = 0xa000;
    const OUTPUT: u64 = 0x9000;

    struct Shape {
        name: &'static str,
        element: ScalarWidth,
        vector: Option<VectorWidth>,
        vex: bool,
    }

    impl Shape {
        fn rhs_offset(&self) -> usize {
            if !self.vex && self.vector.is_some() {
                64
            } else {
                65
            }
        }

        fn lhs_offset(&self) -> usize {
            if self.vex { 32 } else { 0 }
        }

        fn element_bytes(&self) -> usize {
            (self.element.width().bits() / 8) as usize
        }

        fn packets(&self) -> Vec<Vec<u8>> {
            let (one, two, sign, infinity, quiet) = match self.element {
                ScalarWidth::W32 => (0x3f80_0000, 0x4000_0000, 1 << 31, 0x7f80_0000, 1 << 22),
                ScalarWidth::W64 => (
                    0x3ff0_0000_0000_0000u64,
                    0x4000_0000_0000_0000,
                    1 << 63,
                    0x7ff0_0000_0000_0000,
                    1 << 51,
                ),
            };
            let qnan = infinity | quiet | 0x123;
            let snan = infinity | 0x456;
            let pairs = [
                (one, two),
                (sign | one, sign | two),
                (one, one),
                (two, one),
                (0, sign),
                (infinity, infinity),
                (sign | infinity, one),
                (qnan, one),
                (one, sign | qnan),
                (sign | snan, one),
                (one, snan),
                (1, 0),
                (0, sign | 1),
                (1, sign | 1),
                (qnan, 1),
                (1, qnan),
                (snan, 1),
                (1, infinity),
            ];
            let bytes = self.element_bytes();
            let lanes = self
                .vector
                .map_or(1, |width| usize::from(width.bytes()) / bytes);
            let mut packets = Vec::new();
            for control in [0u32, 0x40, 0x8000, 0xa064] {
                for sequence in 0..pairs.len() {
                    let mut packet = vec![0x96; 116];
                    packet[32..64].fill(0x69);
                    for lane in 0..lanes {
                        let (left, right) = pairs[(sequence + lane * 5) % pairs.len()];
                        let offset = lane * bytes;
                        let lhs = self.lhs_offset() + offset;
                        let rhs = self.rhs_offset() + offset;
                        packet[lhs..lhs + bytes].copy_from_slice(&left.to_le_bytes()[..bytes]);
                        packet[rhs..rhs + bytes].copy_from_slice(&right.to_le_bytes()[..bytes]);
                    }
                    packet[112..116].copy_from_slice(&(0x1f80 | control).to_le_bytes());
                    packets.push(packet);
                }
            }
            packets
        }
    }

    let shapes = [
        ("cmpss", ScalarWidth::W32, None),
        ("cmpsd", ScalarWidth::W64, None),
        ("cmpps128", ScalarWidth::W32, Some(VectorWidth::W128)),
        ("cmppd128", ScalarWidth::W64, Some(VectorWidth::W128)),
        ("vcmpss", ScalarWidth::W32, None),
        ("vcmpsd", ScalarWidth::W64, None),
        ("vcmpps128", ScalarWidth::W32, Some(VectorWidth::W128)),
        ("vcmppd128", ScalarWidth::W64, Some(VectorWidth::W128)),
        ("vcmpps256", ScalarWidth::W32, Some(VectorWidth::W256)),
        ("vcmppd256", ScalarWidth::W64, Some(VectorWidth::W256)),
    ]
    .map(|(name, element, vector)| Shape {
        name,
        element,
        vector,
        vex: name.starts_with('v'),
    });
    let mut forms = Vec::new();
    for (shape_index, shape) in shapes.iter().enumerate() {
        for pred in 0..if shape.vex { 32 } else { 8 } {
            for (suffix, memory) in [("reg", false), ("mem", true)] {
                forms.push((
                    format!("{}_p{pred}_{suffix}", shape.name),
                    shape_index,
                    pred,
                    memory,
                ));
            }
        }
    }
    assert_eq!(forms.len(), 448);
    let names: Vec<_> = forms.iter().map(|(name, ..)| name.as_str()).collect();
    let scratch = new_scratch();
    let fixture = build_masm_fixture("ir_fp_masks", &names, &scratch);
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
    let exports = snapshot
        .pe_metadata(Cancellation::NEVER)
        .unwrap()
        .exports
        .unwrap();
    let input_sets: Vec<_> = shapes.iter().map(Shape::packets).collect();
    let input = scratch.join("native-inputs.json");
    let observe = |dll: &Path| {
        let python = env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into());
        let report = checked_output(
            Command::new(python)
                .args([
                    "-I",
                    "-c",
                    r#"
import ctypes, json, sys
dll = ctypes.WinDLL(sys.argv[1])
with open(sys.argv[2], encoding='utf-8') as file:
    requests, input_sets = json.load(file)
results = {}
for name, shape in requests:
    function = getattr(dll, name)
    function.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    function.restype = None
    results[name] = []
    source = ctypes.create_string_buffer(116 + 15)
    aligned_source = (ctypes.addressof(source) + 15) & ~15
    for data in input_sets[shape]:
        ctypes.memmove(aligned_source, bytes(data), len(data))
        output = (ctypes.c_ubyte * 48)(*([0xa5] * 48))
        function(output, aligned_source)
        results[name].append(list(output))
print(json.dumps(results))
"#,
                ])
                .arg(dll)
                .arg(&input),
        );
        serde_json::from_slice::<std::collections::BTreeMap<String, Vec<Vec<u8>>>>(&report.stdout)
            .unwrap()
    };
    let native = if std::is_x86_feature_detected!("avx") {
        let requests: Vec<_> = forms
            .iter()
            .map(|(name, shape, ..)| (name, shape))
            .collect();
        fs::write(
            &input,
            serde_json::to_vec(&(&requests, &input_sets)).unwrap(),
        )
        .unwrap();
        observe(&fixture)
    } else {
        eprintln!("NOT RUN: native floating-point mask comparison records (AVX unavailable)");
        std::collections::BTreeMap::new()
    };
    let mut comparisons = 0;
    let mut c_units = Vec::new();
    for (name, shape_index, expected_predicate, memory) in forms {
        let shape = &shapes[shape_index];
        let entry = exports
            .entries
            .iter()
            .find(|entry| entry.names.iter().any(|export| export.text == name))
            .unwrap()
            .target_rva;
        let ir = snapshot.lift_ir(u64::from(entry), 64).unwrap();
        let ast = leaf_ast(&snapshot, &ir);
        assert!(ir.warnings.is_empty(), "{name}: {:?}", ir.warnings);
        let masks: Vec<_> = ir
            .instructions
            .iter()
            .filter_map(|row| match row.operation {
                Operation::FloatMaskCompare {
                    destination,
                    lhs,
                    rhs,
                    predicate,
                    element_width,
                    vector_width,
                    vex,
                } => Some((
                    destination,
                    lhs,
                    rhs,
                    predicate,
                    element_width,
                    vector_width,
                    vex,
                )),
                _ => None,
            })
            .collect();
        let [(destination, lhs, rhs, predicate, element, vector, vex)] = masks.as_slice() else {
            panic!("expected one floating-point mask comparison in {name}");
        };
        let expected_lhs = if shape.vex { Xmm::Xmm1 } else { Xmm::Xmm0 };
        assert_eq!(
            (
                *destination,
                *lhs,
                predicate.immediate(),
                *element,
                *vector,
                *vex
            ),
            (
                Xmm::Xmm0,
                expected_lhs,
                expected_predicate,
                shape.element,
                shape.vector,
                shape.vex
            ),
            "{name}"
        );
        if memory {
            let PackedLocation::Memory { address } = rhs else {
                panic!("expected memory in {name}");
            };
            assert_eq!(
                (address.base, address.displacement),
                (Some(Gpr::Rdx), shape.rhs_offset() as u64)
            );
        } else {
            assert_eq!(
                *rhs,
                PackedLocation::Register {
                    register: Xmm::Xmm2
                }
            );
        }
        let Some(observed) = native.get(&name) else {
            continue;
        };
        c_units.push(rendered_fixture_unit(&snapshot, u64::from(entry), &name));
        let packets = &input_sets[shape_index];
        assert_eq!(packets.len(), observed.len());
        for (index, (packet, actual)) in packets.iter().zip(observed).enumerate() {
            if shape.vector != Some(VectorWidth::W256) {
                let expected_high = if shape.vex { &[0; 16] } else { &packet[16..32] };
                assert_eq!(&actual[16..32], expected_high, "{name}");
            }
            if shape.vector.is_none() {
                let bytes = shape.element_bytes();
                let lhs = shape.lhs_offset();
                assert_eq!(&actual[bytes..16], &packet[lhs + bytes..lhs + 16], "{name}");
            }
            assert_eq!(&actual[36..40], &[1, 0, 1, 0xa5], "{name}");
            assert_eq!(&actual[40..44], &actual[44..48], "{name}");
            let state = || {
                let mut model = Machine::default();
                model
                    .map_memory(STACK, 0x30_0000u64.to_le_bytes().to_vec(), false)
                    .unwrap();
                // Keep scalar memory operands contiguous and split packed operands
                // across adjacent mappings.
                let split = if memory && shape.vector.is_none() {
                    100
                } else {
                    76
                };
                model
                    .map_memory(INPUT, packet[..split].to_vec(), false)
                    .unwrap();
                model
                    .map_memory(INPUT + split as u64, packet[split..].to_vec(), false)
                    .unwrap();
                model.map_memory(OUTPUT, vec![0xa5; 48], true).unwrap();
                model.set_register(Gpr::Rsp, STACK);
                model.set_register(Gpr::Rdx, INPUT);
                model.set_register(Gpr::Rcx, OUTPUT);
                model.set_mxcsr(u16::from_le_bytes(actual[40..42].try_into().unwrap()));
                model
            };
            let result = compare_leaf(&ast, &ir, 64, state)
                .unwrap_or_else(|error| panic!("{name}[{index}]: {error}"))
                .machine;
            let found: Vec<_> = (0..48)
                .map(|byte| result.read_memory(OUTPUT + byte, Width::W8).unwrap() as u8)
                .collect();
            assert_eq!(&found, actual, "{name}[{index}]");
            comparisons += 1;
        }
    }
    if !native.is_empty() {
        assert_eq!(comparisons, 32_256);
        println!(
            "448 comparison mask forms matched {comparisons} native result, flags, and MXCSR records"
        );
        for (level, rebuilt) in build_vector_float_replays(&scratch, &c_units) {
            assert_vector_records(&observe(&rebuilt), &native, level);
            println!(
                "448 comparison mask exports at {level}: {comparisons} recompiled C comparisons"
            );
        }
    }
}

#[test]
#[ignore = "requires the MSVC x64 assembler, AVX, and Windows Python"]
fn win64_avx_packed_arithmetic_and_sqrt_match_masm() {
    use aletheia_core::cancellation::Cancellation;
    use aletheia_core::ir::{PackedLocation, ScalarOperator, ScalarWidth, VectorWidth, Xmm};

    const STACK: u64 = 0x8000;
    const INPUT: u64 = 0xa000;
    const OUTPUT: u64 = 0x9000;
    const CONTROLS: [u16; 8] = [0, 0x2000, 0x4000, 0x6000, 0x40, 0x8000, 0x8040, 0x20];
    let ops = [
        ("add", Some(ScalarOperator::Add)),
        ("sub", Some(ScalarOperator::Subtract)),
        ("mul", Some(ScalarOperator::Multiply)),
        ("div", Some(ScalarOperator::Divide)),
        ("min", Some(ScalarOperator::Minimum)),
        ("max", Some(ScalarOperator::Maximum)),
        ("sqrt", None),
    ];
    let mut forms = Vec::new();
    for (op, operator) in ops {
        for (suffix, element_width) in [("ps", ScalarWidth::W32), ("pd", ScalarWidth::W64)] {
            for width in [VectorWidth::W128, VectorWidth::W256] {
                for memory in [false, true] {
                    let bits = u32::from(width.bytes()) * 8;
                    let operand = if memory { "mem" } else { "reg" };
                    forms.push((
                        format!("v{op}{suffix}{bits}_{operand}"),
                        operator,
                        element_width,
                        width,
                        memory,
                    ));
                }
            }
        }
    }
    let names: Vec<_> = forms.iter().map(|(name, ..)| name.as_str()).collect();
    let scratch = new_scratch();
    let fixture = build_masm_fixture("ir_avx_packed_arithmetic", &names, &scratch);
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
    let exports = snapshot
        .pe_metadata(Cancellation::NEVER)
        .unwrap()
        .exports
        .unwrap();
    let native_cases = |element_width: ScalarWidth, width: VectorWidth| {
        let (fraction, bias, sign) = match element_width {
            ScalarWidth::W32 => (23, 127u64, 1u64 << 31),
            ScalarWidth::W64 => (52, 1023u64, 1u64 << 63),
        };
        let one = bias << fraction;
        let two = (bias + 1) << fraction;
        let half = (bias - 1) << fraction;
        let quiet = 1 << (fraction - 1);
        let three = two | quiet;
        let minimum = 1 << fraction;
        let infinity = (bias * 2 + 1) << fraction;
        let maximum = infinity - 1;
        let qa = infinity | quiet | 0x123;
        let qb = sign | infinity | quiet | 0x456;
        let sa = infinity | 0x234;
        let sb = sign | infinity | 0x567;
        let pairs = [
            (one, one),
            (one, three),
            (two, half),
            (one, (bias - fraction - 1) << fraction),
            (0, sign),
            (sign, 0),
            (maximum, maximum),
            (maximum, half),
            (0, 0),
            (one, 0),
            (sign | one, sign | one),
            (minimum, half),
            (minimum, three),
            (minimum, minimum - 1),
            (1, one),
            (one, 1),
            (0, infinity),
            (infinity, sign | infinity),
            (infinity, infinity),
            (qa, qb),
            (sa, sb),
            (sa, qb),
            (qa, one),
            (one, sb),
        ];
        let bytes = (element_width.width().bits() / 8) as usize;
        let mut packets = Vec::new();
        for control in CONTROLS {
            for offset in 0..pairs.len() {
                let mut packet = vec![0x96; 116];
                for (lane, start) in (0..usize::from(width.bytes())).step_by(bytes).enumerate() {
                    let (left, right) = pairs[(offset + lane * 5) % pairs.len()];
                    packet[start..start + bytes].copy_from_slice(&left.to_le_bytes()[..bytes]);
                    packet[33 + start..33 + start + bytes]
                        .copy_from_slice(&right.to_le_bytes()[..bytes]);
                }
                packet[112..116].copy_from_slice(&u32::from(0x1f80 | control).to_le_bytes());
                packets.push(packet);
            }
        }
        packets
    };

    let input = scratch.join("native-inputs.json");
    let observe = |dll: &Path| {
        let python = env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into());
        let report = checked_output(
            Command::new(python)
                .args([
                    "-I",
                    "-c",
                    r#"
import ctypes, json, sys
dll = ctypes.WinDLL(sys.argv[1])
results = {}
with open(sys.argv[2], encoding='utf-8') as input_file:
    inputs = json.load(input_file)
for name, packets in inputs:
    function = getattr(dll, name)
    function.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    function.restype = None
    results[name] = []
    for data in packets:
        source = (ctypes.c_ubyte * 116)(*data)
        output = (ctypes.c_ubyte * 48)(*([0xa5] * 48))
        function(output, source)
        results[name].append(list(output))
print(json.dumps(results))
"#,
                ])
                .arg(dll)
                .arg(&input),
        );
        serde_json::from_slice::<std::collections::BTreeMap<String, Vec<Vec<u8>>>>(&report.stdout)
            .unwrap()
    };
    let native = if std::is_x86_feature_detected!("avx") {
        let inputs: Vec<_> = forms
            .iter()
            .map(|(name, _, element_width, width, _)| (name, native_cases(*element_width, *width)))
            .collect();
        fs::write(&input, serde_json::to_vec(&inputs).unwrap()).unwrap();
        observe(&fixture)
    } else {
        eprintln!("NOT RUN: native packed arithmetic records (AVX unavailable)");
        std::collections::BTreeMap::new()
    };
    let mut c_units = Vec::new();
    for (name, operator, element_width, width, memory) in forms {
        let entry = exports
            .entries
            .iter()
            .find(|entry| entry.names.iter().any(|export| export.text == name))
            .unwrap()
            .target_rva;
        let ir = snapshot.lift_ir(u64::from(entry), 64).unwrap();
        assert!(ir.warnings.is_empty(), "{name}: {:?}", ir.warnings);
        let computed: Vec<_> = ir
            .instructions
            .iter()
            .filter_map(|row| match row.operation {
                Operation::AvxPackedArithmetic {
                    destination,
                    left,
                    source,
                    width,
                    element_width,
                    operator,
                } => {
                    assert_eq!(left, Xmm::Xmm0);
                    Some((destination, source, width, element_width, Some(operator)))
                }
                Operation::AvxPackedSqrt {
                    destination,
                    source,
                    width,
                    element_width,
                } => Some((destination, source, width, element_width, None)),
                _ => None,
            })
            .collect();
        let [(destination, operand, vector, element, actual)] = computed.as_slice() else {
            panic!("expected one packed arithmetic instruction in {name}");
        };
        assert_eq!(
            (*destination, *vector, *element, *actual),
            (Xmm::Xmm2, width, element_width, operator)
        );
        if memory {
            let PackedLocation::Memory { address } = operand else {
                panic!("expected memory in {name}");
            };
            assert_eq!((address.base, address.displacement), (Some(Gpr::Rdx), 33));
        } else {
            assert_eq!(
                *operand,
                PackedLocation::Register {
                    register: Xmm::Xmm1
                }
            );
        }
        let Some(observed) = native.get(&name) else {
            continue;
        };
        c_units.push(rendered_fixture_unit(&snapshot, u64::from(entry), &name));
        let view = snapshot
            .decompile_with_renderer(
                u64::from(entry),
                64,
                Default::default(),
                Renderer::Ast,
                Cancellation::NEVER,
            )
            .unwrap();
        let ast = view.ast.unwrap();
        let packets = native_cases(element_width, width);
        assert_eq!(packets.len(), observed.len());
        for (index, (packet, actual)) in packets.into_iter().zip(observed).enumerate() {
            if width == VectorWidth::W128 {
                assert_eq!(&actual[16..32], &[0; 16], "{name}");
            }
            assert_eq!(&actual[36..40], &[1, 0, 1, 0xa5], "{name}");
            assert_eq!(&actual[40..44], &actual[44..48], "{name}");
            let state = || {
                let mut model = Machine::default().with_memory_write_trace();
                model
                    .map_memory(STACK, 0x30_0000u64.to_le_bytes().to_vec(), false)
                    .unwrap();
                model
                    .map_memory(INPUT, packet[..45].to_vec(), false)
                    .unwrap();
                model
                    .map_memory(INPUT + 45, packet[45..].to_vec(), false)
                    .unwrap();
                model.map_memory(OUTPUT, vec![0xa5; 48], true).unwrap();
                model.set_register(Gpr::Rsp, STACK);
                model.set_register(Gpr::Rdx, INPUT);
                model.set_register(Gpr::Rcx, OUTPUT);
                model.set_mxcsr(u16::from_le_bytes(actual[40..42].try_into().unwrap()));
                model
            };
            let reference = state().run(&ir, 64).unwrap();
            let ast_result = eval::run(&ast, state(), 4096, Cancellation::NEVER)
                .unwrap_or_else(|error| panic!("{name} record {index}: {error}\n{}", view.source));
            assert_same_integer_state(&ast_result, &reference);
            assert_eq!(
                ast_result.machine.zmm(Xmm::Xmm2),
                reference.machine.zmm(Xmm::Xmm2),
                "{name} record {index}"
            );
            assert_eq!(ast_result.machine.mxcsr(), reference.machine.mxcsr());
            let result = &reference.machine;
            let found: Vec<_> = (0..48)
                .map(|byte| result.read_memory(OUTPUT + byte, Width::W8).unwrap() as u8)
                .collect();
            assert_eq!(&found, actual, "{name} native record {index}");
        }
        println!("{name}: {} native vectors and MXCSR values", observed.len());
    }
    if !c_units.is_empty() {
        for (level, rebuilt) in build_vector_float_replays(&scratch, &c_units) {
            let actual = observe(&rebuilt);
            assert_vector_records(&actual, &native, level);
            println!(
                "{} AVX packed exports at {level}: {} recompiled C comparisons",
                native.len(),
                native.values().map(Vec::len).sum::<usize>()
            );
        }
    }
}

#[test]
#[ignore = "requires the MSVC x64 assembler, AVX, and Windows Python"]
fn win64_avx_scalar_arithmetic_and_sqrt_match_masm() {
    use aletheia_core::cancellation::Cancellation;
    use aletheia_core::ir::{ScalarLocation, ScalarOperator, ScalarWidth, Xmm};

    const STACK: u64 = 0x8000;
    const INPUT: u64 = 0xa000;
    const OUTPUT: u64 = 0x9000;
    const MASKED: u16 = 0x1f80;
    const RECORD: usize = 48;
    let operations = [
        ("add", Some(ScalarOperator::Add)),
        ("sub", Some(ScalarOperator::Subtract)),
        ("mul", Some(ScalarOperator::Multiply)),
        ("div", Some(ScalarOperator::Divide)),
        ("min", Some(ScalarOperator::Minimum)),
        ("max", Some(ScalarOperator::Maximum)),
        ("sqrt", None),
    ];
    let mut forms = Vec::new();
    for (operation, operator) in operations {
        for (suffix, width) in [("ss", ScalarWidth::W32), ("sd", ScalarWidth::W64)] {
            for (operand, memory) in [("reg", false), ("mem", true)] {
                forms.push((
                    format!("v{operation}{suffix}_{operand}"),
                    operator,
                    width,
                    memory,
                ));
            }
        }
    }
    let names: Vec<_> = forms
        .iter()
        .map(|(name, ..)| name.as_str())
        .chain(["probe_avx_scalar_return"])
        .collect();
    let scratch = new_scratch();
    let fixture = build_masm_fixture("ir_avx_scalar_arithmetic", &names, &scratch);
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
    let exports = snapshot
        .pe_metadata(Cancellation::NEVER)
        .unwrap()
        .exports
        .unwrap();
    let python = env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into());
    let native_reference = r#"
import ctypes, json, sys
dll = ctypes.WinDLL(sys.argv[1])
function = getattr(dll, sys.argv[2])
function.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
function.restype = None
name = sys.argv[2]
probe = None
if name.endswith('_mem'):
    probe_dll = ctypes.WinDLL(sys.argv[4])
    probe = probe_dll.probe_avx_scalar_return
    probe.argtypes = [ctypes.c_void_p] * 3
    probe.restype = ctypes.c_uint64
    width = 4 if name.split('_')[0].endswith('ss') else 8
    mask = (1 << (width * 8)) - 1
results = []
for data in json.loads(sys.argv[3]):
    source = (ctypes.c_ubyte * 64)(*data)
    output = (ctypes.c_ubyte * 48)(*([0xa5] * 48))
    if probe is None:
        function(output, source)
    else:
        result = probe(ctypes.cast(function, ctypes.c_void_p), output, source)
        assert result & mask == int.from_bytes(bytes(output)[:width], 'little'), (name, data, result)
    results.append(list(output))
print(json.dumps(results))
"#;

    let observe = |dll: &Path, name: &str, request: &str| {
        let run = checked_output(
            Command::new(&python)
                .args(["-I", "-c", native_reference])
                .arg(dll)
                .args([name, request])
                .arg(&fixture),
        );
        serde_json::from_slice::<Vec<Vec<u8>>>(&run.stdout).unwrap()
    };
    let mut c_units = Vec::new();
    let mut replays = Vec::new();
    for (name, operator, width, memory) in forms {
        let entry = exports
            .entries
            .iter()
            .find(|entry| entry.names.iter().any(|export| export.text == name))
            .unwrap()
            .target_rva;
        let ir = snapshot.lift_ir(u64::from(entry), 64).unwrap();
        let ast = leaf_ast(&snapshot, &ir);
        assert!(ir.warnings.is_empty(), "{name}: {:?}", ir.warnings);
        let computed: Vec<_> = ir
            .instructions
            .iter()
            .filter_map(|row| match row.operation {
                Operation::AvxScalarArithmetic {
                    destination,
                    left,
                    source,
                    width,
                    operator,
                } => Some((destination, left, source, width, Some(operator))),
                Operation::AvxScalarSqrt {
                    destination,
                    merge,
                    source,
                    width,
                } => Some((destination, merge, source, width, None)),
                _ => None,
            })
            .collect();
        let [(destination, first, source, actual_width, actual_operator)] = computed.as_slice()
        else {
            panic!("expected one AVX scalar operation in {name}");
        };
        assert_eq!(
            (*destination, *first, *actual_width, *actual_operator),
            (
                if memory { Xmm::Xmm0 } else { Xmm::Xmm2 },
                Xmm::Xmm0,
                width,
                operator
            )
        );
        if memory {
            let ScalarLocation::Memory { address } = source else {
                panic!("expected memory in {name}");
            };
            assert_eq!((address.base, address.displacement), (Some(Gpr::Rdx), 8));
        } else {
            assert_eq!(
                *source,
                ScalarLocation::Xmm {
                    register: Xmm::Xmm1
                }
            );
        }
        if !std::is_x86_feature_detected!("avx") {
            eprintln!("NOT RUN: native {name} (AVX unavailable)");
            continue;
        }

        let (fraction, bias, sign) = match width {
            ScalarWidth::W32 => (23, 127u64, 1u64 << 31),
            ScalarWidth::W64 => (52, 1023u64, 1u64 << 63),
        };
        let one = bias << fraction;
        let two = (bias + 1) << fraction;
        let half = (bias - 1) << fraction;
        let quiet = 1 << (fraction - 1);
        let three = two | quiet;
        let min_normal = 1 << fraction;
        let infinity = (bias * 2 + 1) << fraction;
        let maximum = infinity - 1;
        let qa = infinity | quiet | 0x123;
        let qb = sign | infinity | quiet | 0x456;
        let sa = infinity | 0x234;
        let sb = sign | infinity | 0x567;
        let mut cases = Vec::new();
        for round in 0..4 {
            cases.extend(
                [
                    (one, one),
                    (one, two),
                    (one, three),
                    (one, (bias - fraction - 1) << fraction),
                    (0, sign),
                    (sign, 0),
                    (maximum, maximum),
                    (maximum, two),
                    (maximum, half),
                    (one, 0),
                    (0, 0),
                    (sign | one, sign | one),
                ]
                .map(|(left, right)| (left, right, MASKED | (round << 13))),
            );
        }
        for control in [0, 0x40, 0x8000, 0x8040] {
            cases.extend(
                [
                    (1, one),
                    (one, 1),
                    (sign | 1, 0),
                    (min_normal, half),
                    (min_normal, three),
                    (min_normal, min_normal - 1),
                ]
                .map(|(left, right)| (left, right, MASKED | control)),
            );
        }
        cases.extend(
            [
                (infinity, infinity),
                (infinity, sign | infinity),
                (0, infinity),
                (qa, qb),
                (qa, sb),
                (sa, qb),
                (sa, sb),
                (one, qb),
                (qa, one),
                (sa, two),
            ]
            .map(|(left, right)| (left, right, MASKED | 0x04)),
        );
        let packets: Vec<_> = cases
            .iter()
            .map(|&(left, right, mxcsr)| {
                let mut bytes = vec![0x96; 64];
                bytes[..8].copy_from_slice(&left.to_le_bytes());
                bytes[8..16].copy_from_slice(&right.to_le_bytes());
                bytes[16..20].copy_from_slice(&u32::from(mxcsr).to_le_bytes());
                if width == ScalarWidth::W32 {
                    bytes[4..8].copy_from_slice(&[0xa1, 0x82, 0xc3, 0x64]);
                    bytes[12..16].copy_from_slice(&[0xb1, 0x92, 0xd3, 0x74]);
                }
                bytes
            })
            .collect();
        let request = serde_json::to_string(&packets).unwrap();
        let observed = observe(&fixture, &name, &request);
        assert_eq!(observed.len(), packets.len());
        let scalar_bytes = (width.width().bits() / 8) as usize;
        for ((packet, observed), &(left, right, mxcsr)) in packets.iter().zip(&observed).zip(&cases)
        {
            assert_eq!(&observed[scalar_bytes..16], &packet[scalar_bytes..16]);
            assert_eq!(&observed[16..32], &[0; 16]);
            assert_eq!(&observed[36..40], &[1, 0, 1, 0xa5]);
            assert_eq!(&observed[40..44], &observed[44..48]);
            let state = || {
                let mut model = Machine::default();
                model
                    .map_memory(STACK, 0x30_0000u64.to_le_bytes().to_vec(), false)
                    .unwrap();
                model.map_memory(INPUT, packet.clone(), false).unwrap();
                model.map_memory(OUTPUT, vec![0xa5; RECORD], true).unwrap();
                model.set_register(Gpr::Rsp, STACK);
                model.set_register(Gpr::Rdx, INPUT);
                model.set_register(Gpr::Rcx, OUTPUT);
                model.set_mxcsr(u16::from_le_bytes(observed[40..42].try_into().unwrap()));
                model
            };
            let output = compare_leaf(&ast, &ir, 64, state).unwrap().machine;
            let bytes: Vec<_> = (0..RECORD)
                .map(|index| {
                    output
                        .read_memory(OUTPUT + index as u64, Width::W8)
                        .unwrap() as u8
                })
                .collect();
            assert_eq!(
                &bytes, observed,
                "{name}(lhs={left:#x}, rhs={right:#x}, mxcsr={mxcsr:#06x})"
            );
        }
        println!(
            "{name}: {} native result, lane, flag, and MXCSR records",
            cases.len()
        );
        c_units.push(rendered_fixture_unit(&snapshot, u64::from(entry), &name));
        replays.push(VectorReplay {
            name,
            request,
            observed,
        });
    }
    if !c_units.is_empty() {
        compare_scalar_vector_replays(&scratch, &c_units, &replays, observe);
    }
}

#[test]
#[ignore = "requires the MSVC x64 assembler, AVX, and Windows Python"]
fn win64_avx_scalar_moves_match_masm() {
    use aletheia_core::cancellation::Cancellation;
    use aletheia_core::ir::{ScalarWidth, Xmm};

    const STACK: u64 = 0x8000;
    const OUTPUT: u64 = 0x9000;
    const INPUT: u64 = 0xa000;
    const RECORD: usize = 232;
    let names = ["vmovss_lanes", "vmovsd_lanes"];
    const LEGACY: &str = "legacy_load_zero_xmm";
    let scratch = new_scratch();
    let fixture = build_masm_fixture(
        "ir_avx_scalar_moves",
        &[names[0], names[1], LEGACY],
        &scratch,
    );
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
    let exports = snapshot
        .pe_metadata(Cancellation::NEVER)
        .unwrap()
        .exports
        .unwrap();
    let pattern_inputs: Vec<Vec<u8>> = (0..12)
        .map(|seed| {
            (0..64)
                .map(|index| (index * 13 + seed * 19) as u8)
                .collect()
        })
        .collect();
    let python = env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into());
    let native_reference = r#"
import ctypes, json, sys
dll = ctypes.WinDLL(sys.argv[1])
function = getattr(dll, sys.argv[2])
function.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
function.restype = None
results = []
for data in json.loads(sys.argv[3]):
    source = (ctypes.c_ubyte * 64)(*data)
    output = (ctypes.c_ubyte * 232)(*([0xa5] * 232))
    function(output, source)
    results.append(list(output))
print(json.dumps(results))
"#;
    let observe = |dll: &Path, name: &str, request: &str| {
        let run = checked_output(
            Command::new(&python)
                .args(["-I", "-c", native_reference])
                .arg(dll)
                .args([name, request]),
        );
        serde_json::from_slice::<Vec<Vec<u8>>>(&run.stdout).unwrap()
    };
    let mut c_units = Vec::new();
    let mut replays = Vec::new();
    for (name, width) in names.into_iter().zip([ScalarWidth::W32, ScalarWidth::W64]) {
        let entry = exports
            .entries
            .iter()
            .find(|entry| entry.names.iter().any(|export| export.text == name))
            .unwrap()
            .target_rva;
        let ir = snapshot.lift_ir(u64::from(entry), 64).unwrap();
        let ast = leaf_ast(&snapshot, &ir);
        assert!(ir.warnings.is_empty(), "{name}: {:?}", ir.warnings);
        let merges: Vec<_> = ir
            .instructions
            .iter()
            .filter_map(|row| match row.operation {
                Operation::MergeAvxScalar {
                    destination,
                    merge,
                    source,
                    width: actual,
                } => {
                    assert_eq!(actual, width);
                    Some((destination, merge, source))
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            merges,
            [
                (Xmm::Xmm2, Xmm::Xmm0, Xmm::Xmm1),
                (Xmm::Xmm2, Xmm::Xmm0, Xmm::Xmm1),
                (Xmm::Xmm0, Xmm::Xmm0, Xmm::Xmm1),
                (Xmm::Xmm1, Xmm::Xmm0, Xmm::Xmm1),
            ]
        );
        assert!(ir.instructions.iter().any(|row| matches!(row.operation,
            Operation::LoadAvxScalar {width: actual, address, ..} if actual == width && address.displacement == 7)));
        if !std::is_x86_feature_detected!("avx") {
            eprintln!("NOT RUN: native {name} (AVX unavailable)");
            continue;
        }
        let count = (width.width().bits() / 8) as usize;
        let special_values: [u64; 4] = match width {
            ScalarWidth::W32 => [0x7f80_0123, 0x7fc0_0456, 0x8000_0000, 1],
            ScalarWidth::W64 => [
                0x7ff0_0000_0000_0123,
                0x7ff8_0000_0000_0456,
                0x8000_0000_0000_0000,
                1,
            ],
        };
        let mut inputs = pattern_inputs.clone();
        inputs.extend(special_values.map(|value| {
            let mut packet = vec![0xa5; 64];
            let bytes = value.to_le_bytes();
            packet[7..7 + count].copy_from_slice(&bytes[..count]);
            packet[32..32 + count].copy_from_slice(&bytes[..count]);
            packet
        }));
        let request = serde_json::to_string(&inputs).unwrap();
        let observed = observe(&fixture, name, &request);
        assert_eq!(observed.len(), inputs.len());
        for (input, observed) in inputs.iter().zip(&observed) {
            let mut expected = [0xa5; RECORD];
            let mut merged = [0; 32];
            merged[..count].copy_from_slice(&input[32..32 + count]);
            merged[count..16].copy_from_slice(&input[count..16]);
            for vector in expected[..128].as_chunks_mut::<32>().0 {
                *vector = merged;
            }
            expected[128..160].fill(0);
            expected[128..128 + count].copy_from_slice(&input[7..7 + count]);
            expected[165..165 + count].copy_from_slice(&input[32..32 + count]);
            expected[192..224].copy_from_slice(&input[32..64]);
            assert_eq!(&observed[228..232], &observed[224..228]);
            expected[224..].copy_from_slice(&observed[224..]);
            assert_eq!(observed.as_slice(), expected, "native {name}");
            let state = || {
                let mut model = Machine::default();
                model
                    .map_memory(STACK, 0x30_0000u64.to_le_bytes().to_vec(), false)
                    .unwrap();
                model.map_memory(INPUT, input.clone(), false).unwrap();
                model.map_memory(OUTPUT, vec![0xa5; RECORD], true).unwrap();
                model.set_register(Gpr::Rsp, STACK);
                model.set_register(Gpr::Rdx, INPUT);
                model.set_register(Gpr::Rcx, OUTPUT);
                model.set_mxcsr(u16::from_le_bytes(observed[224..226].try_into().unwrap()));
                model
            };
            let result = compare_leaf(&ast, &ir, 64, state).unwrap().machine;
            let output: Vec<_> = (0..RECORD)
                .map(|i| result.read_memory(OUTPUT + i as u64, Width::W8).unwrap() as u8)
                .collect();
            assert_eq!(&output, observed, "modeled {name}");
        }
        println!(
            "{name}: {} native lane, scalar memory, and MXCSR records",
            inputs.len()
        );
        c_units.push(rendered_fixture_unit(&snapshot, u64::from(entry), name));
        replays.push(VectorReplay {
            name: name.to_owned(),
            request,
            observed,
        });
    }
    let entry = exports
        .entries
        .iter()
        .find(|entry| entry.names.iter().any(|name| name.text == LEGACY))
        .unwrap()
        .target_rva;
    let mut inputs = pattern_inputs;
    inputs.extend([0x7f80_0123u32, 0x7fc0_0456, 0x8000_0000, 1].map(|value| {
        let mut packet = vec![0xa5; 64];
        packet[..4].copy_from_slice(&value.to_le_bytes());
        packet
    }));
    let request = serde_json::to_string(&inputs).unwrap();
    let observed = observe(&fixture, LEGACY, &request);
    assert_eq!(observed.len(), inputs.len());
    for (input, output) in inputs.iter().zip(&observed) {
        let mut expected = [0xa5; RECORD];
        expected[..4].copy_from_slice(&input[..4]);
        expected[4..16].fill(0);
        assert_eq!(output.as_slice(), expected, "native {LEGACY}");
    }
    c_units.push(rendered_fixture_unit(&snapshot, u64::from(entry), LEGACY));
    replays.push(VectorReplay {
        name: LEGACY.to_owned(),
        request,
        observed,
    });
    compare_scalar_vector_replays(&scratch, &c_units, &replays, observe);
}

#[test]
#[ignore = "requires the MSVC x64 assembler, AVX, and Windows Python"]
fn win64_avx_packed_moves_and_zero_match_masm() {
    use aletheia_core::cancellation::Cancellation;
    use aletheia_core::ir::VectorWidth;

    const STACK: u64 = 0x8000;
    const OUTPUT: u64 = 0x9000;
    const INPUT: u64 = 0xa000;
    const OUTPUT_BYTES: usize = 160;
    let forms = [
        ("vmovaps128", VectorWidth::W128, true),
        ("vmovapd128", VectorWidth::W128, true),
        ("vmovdqa128", VectorWidth::W128, true),
        ("vmovups128", VectorWidth::W128, false),
        ("vmovupd128", VectorWidth::W128, false),
        ("vmovdqu128", VectorWidth::W128, false),
        ("vmovaps256", VectorWidth::W256, true),
        ("vmovapd256", VectorWidth::W256, true),
        ("vmovdqa256", VectorWidth::W256, true),
        ("vmovups256", VectorWidth::W256, false),
        ("vmovupd256", VectorWidth::W256, false),
        ("vmovdqu256", VectorWidth::W256, false),
    ];
    let names: Vec<_> = forms
        .iter()
        .map(|(name, ..)| *name)
        .chain(["avx_zero_upper", "avx_zero_all"])
        .collect();
    let exports: Vec<_> = names
        .iter()
        .copied()
        .chain(["probe_avx_nonvolatiles"])
        .collect();
    let fixture = build_masm_fixture("ir_avx_moves", &exports, &new_scratch());
    let runtime = assemble_runtime_fixture("vector_memory", c_runtime::VECTOR_MEMORY_X64);
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
    let exports = snapshot
        .pe_metadata(Cancellation::NEVER)
        .unwrap()
        .exports
        .unwrap();
    let inputs: Vec<Vec<u8>> = (0..8)
        .map(|seed| (0..64).map(|byte| (byte * 17 + seed * 37) as u8).collect())
        .collect();
    let python = env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into());
    let native_reference = r#"
import ctypes, json, sys
dll = ctypes.WinDLL(sys.argv[1])
function = getattr(dll, sys.argv[2])
function.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
function.restype = None
probe = None
if sys.argv[2].startswith("avx_zero_"):
    probe_dll = ctypes.WinDLL(sys.argv[4])
    probe = probe_dll.probe_avx_nonvolatiles
    probe.argtypes = [ctypes.c_void_p] * 4
    probe.restype = ctypes.c_uint32
results = []
for case, data in enumerate(json.loads(sys.argv[3])):
    source = ctypes.create_string_buffer(96)
    target = ctypes.create_string_buffer(192)
    source_address = (ctypes.addressof(source) + 31) & ~31
    target_address = (ctypes.addressof(target) + 31) & ~31
    ctypes.memmove(source_address, bytes(data), 64)
    ctypes.memset(target_address, 0xa5, 160)
    if probe is None:
        function(target_address, source_address)
    else:
        seeds = bytes((byte * 29 + case * 43) & 255 for byte in range(160))
        sentinel = ctypes.create_string_buffer(seeds)
        address = ctypes.cast(function, ctypes.c_void_p).value
        matches = probe(address, target_address, source_address, ctypes.addressof(sentinel))
        assert matches == 0xffff, (sys.argv[2], case, matches)
    results.append(list(ctypes.string_at(target_address, 160)))
print(json.dumps(results))
"#;
    for name in names {
        let entry = exports
            .entries
            .iter()
            .find(|entry| entry.names.iter().any(|export| export.text == name))
            .unwrap()
            .target_rva;
        let ir = snapshot.lift_ir(u64::from(entry), 64).unwrap();
        let ast = leaf_ast(&snapshot, &ir);
        assert!(ir.warnings.is_empty(), "{name}: {:?}", ir.warnings);
        let form = forms.iter().find(|(form, ..)| *form == name);
        if let Some(&(_, width, aligned)) = form {
            assert!(
                matches!(ir.instructions[2].operation, Operation::LoadVector {width: actual, aligned: a, ..} if actual == width && a == aligned)
            );
            assert!(
                matches!(ir.instructions[4].operation, Operation::CopyVector {width: actual, ..} if actual == width)
            );
            assert!(
                matches!(ir.instructions[7].operation, Operation::StoreVector {width: actual, aligned: a, ..} if actual == width && a == aligned)
            );
        }
        if !std::is_x86_feature_detected!("avx") {
            eprintln!("NOT RUN: native {name} (AVX unavailable)");
            continue;
        }
        let request = serde_json::to_string(&inputs).unwrap();
        let observe = |dll: &Path| -> Vec<Vec<u8>> {
            let native = checked_output(
                Command::new(&python)
                    .args(["-I", "-c", native_reference])
                    .arg(dll)
                    .arg(name)
                    .arg(&request)
                    .arg(&fixture),
            );
            serde_json::from_slice(&native.stdout).unwrap()
        };
        let observed = observe(&fixture);
        check_vector_fixture_c(
            &snapshot,
            u64::from(entry),
            name,
            &runtime,
            &observed,
            observe,
        );
        assert_eq!(observed.len(), inputs.len());
        for (input, observed) in inputs.iter().zip(observed) {
            let mut expected = [0xa5; OUTPUT_BYTES];
            if let Some(&(_, width, aligned)) = form {
                let shift = usize::from(!aligned);
                let count = usize::from(width.bytes());
                expected[..64].fill(0);
                expected[..count].copy_from_slice(&input[shift..shift + count]);
                expected[32..32 + count].copy_from_slice(&input[shift..shift + count]);
                expected[64 + shift..64 + shift + count].copy_from_slice(&input[32..32 + count]);
                expected[128..].copy_from_slice(&input[32..]);
            } else if name == "avx_zero_all" {
                expected[..64].fill(0);
            } else {
                expected[..16].copy_from_slice(&input[..16]);
                expected[16..32].copy_from_slice(&input[48..]);
                expected[32..48].copy_from_slice(&input[..16]);
                expected[48..64].fill(0);
            }
            assert_eq!(observed, expected, "native {name}");
            let state = || {
                let mut model = Machine::default();
                let mut stack = vec![0; 0x108];
                stack[0x100..].copy_from_slice(&0x30_0000u64.to_le_bytes());
                model.map_memory(STACK, stack, true).unwrap();
                model
                    .map_memory(INPUT, input[..19].to_vec(), false)
                    .unwrap();
                model
                    .map_memory(INPUT + 19, input[19..].to_vec(), false)
                    .unwrap();
                for (offset, len) in [(0, 19), (19, 70), (89, OUTPUT_BYTES - 89)] {
                    model
                        .map_memory(OUTPUT + offset as u64, vec![0xa5; len], true)
                        .unwrap();
                }
                model.set_register(Gpr::Rsp, STACK + 0x100);
                model.set_register(Gpr::Rcx, OUTPUT);
                model.set_register(Gpr::Rdx, INPUT);
                model
            };
            let result = compare_leaf(&ast, &ir, 64, state).unwrap().machine;
            let output: Vec<_> = (0..OUTPUT_BYTES)
                .map(|i| result.read_memory(OUTPUT + i as u64, Width::W8).unwrap() as u8)
                .collect();
            assert_eq!(output, observed, "modeled {name}");
        }
        println!("{name}: {} complete native result buffers", inputs.len());
    }
}

#[test]
#[ignore = "requires the MSVC x64 assembler and Windows Python"]
fn win64_preserves_guards_for_captured_pointee_reads() {
    use aletheia_core::cancellation::Cancellation;
    use aletheia_core::ir::calls::PointerMemory;

    const POSITIVE: [&str; 4] = [
        "captured_byte",
        "captured_scan",
        "captured_borrow_scan",
        "captured_fixed",
    ];
    const CALLERS: [&str; 2] = ["captured_call", "captured_nested"];
    const PRODUCT: [&str; 2] = ["captured_product", "captured_product_call"];
    // The captured-pointee proof refuses these; they render through exact
    // accessors instead, with the byte read inside the bound check
    // (`win64_c_opaque_pointer_reads_match_native` runs them natively).
    const OPAQUE: [&str; 5] = [
        "captured_narrow",
        "captured_wrong_root",
        "captured_changed_index",
        "captured_late",
        "captured_partial_pointer",
    ];
    // A path around the bound check reaches the read through a join. The
    // data pointer and index carry provenance on both paths (decompiler
    // completion map P1.1), so the read renders through an exact accessor
    // too; the same native test runs it on both paths.
    const UNCHECKED: &str = "captured_unchecked_path";
    const FALLBACK: [&str; 3] = [
        "captured_call_narrow",
        "captured_call_late",
        "captured_call_private",
    ];
    let names: Vec<_> = POSITIVE
        .into_iter()
        .chain(CALLERS)
        .chain(PRODUCT)
        .chain(OPAQUE)
        .chain([UNCHECKED])
        .chain(FALLBACK)
        .collect();
    let fixture = build_masm_fixture("ir_captured_reads", &names, &new_scratch());
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
    let exports = snapshot
        .pe_metadata(Cancellation::NEVER)
        .unwrap()
        .exports
        .unwrap();
    let entry = |name| {
        u64::from(
            exports
                .entries
                .iter()
                .find(|entry| entry.names.iter().any(|export| export.text == name))
                .unwrap()
                .target_rva,
        )
    };
    for name in OPAQUE {
        let preview = render_native(&snapshot, entry(name), 64, Renderer::C);
        assert_eq!(preview.dialect, Some(Dialect::C), "{name}");
        let lines: Vec<_> = preview.source.lines().collect();
        let guard = lines
            .iter()
            .position(|line| line.trim_start().starts_with("if (!("));
        let read = lines.iter().position(|line| line.contains("load_u8(("));
        assert!(
            guard.zip(read).is_some_and(|(guard, read)| guard < read),
            "{name}\n{}",
            preview.source
        );
        assert_eq!(preview.source.matches("load_u8((").count(), 1, "{name}");
    }
    let preview = render_native(&snapshot, entry(UNCHECKED), 64, Renderer::C);
    assert_eq!(preview.dialect, Some(Dialect::C), "{}", preview.source);
    assert_eq!(
        preview.source.matches("load_u8((").count(),
        1,
        "{}",
        preview.source
    );
    for name in FALLBACK {
        let preview = render_native(&snapshot, entry(name), 64, Renderer::C);
        assert_eq!(preview.dialect, Some(Dialect::Evidence), "{name}");
    }

    let python = env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into());
    const REPLAY: &str = r#"
import ctypes as ct, json, sys

class Cursor(ct.Structure):
    _fields_ = [("data", ct.c_void_p), ("size", ct.c_uint64), ("position", ct.c_uint64)]

dll = ct.WinDLL(sys.argv[1])
name = sys.argv[2]
read = getattr(dll, name)
read.argtypes = (ct.c_uint64, ct.POINTER(Cursor))
read.restype = ct.c_uint64
out = []
for index, seed in enumerate((0, 1, 3, 19, 211, 237, 253, 255)):
    data = bytes((i * 17 + seed) & 255 for i in range(63)) + bytes([255])
    buffer = ct.create_string_buffer(data)
    base = ct.addressof(buffer)
    for size in (0, 1, 7, 32, 64, 0x100000000, 0x100000003, 0xffffffffffffffff):
        for start in (0, 1, 6, 7, 31, 32, 63, 0xffffffffffffffff):
            # The fixture always stops before reading outside these 64 bytes.
            cursor = Cursor(base if size else None, size, start)
            initial = (0, 1, (1 << 64) - 1, 7, (1 << 64) - 128, 255, 3, 13)[index]
            pos, result = start, 0
            if name == "captured_fixed" and size:
                result, pos = data[0], 1
            elif name in ("captured_byte", "captured_call", "captured_nested") and pos < size:
                result, pos = data[pos], pos + 1
            elif name in ("captured_scan", "captured_borrow_scan"):
                # For wide limits, make the carry or borrow stop the scan on
                # the last byte if it reaches that far.
                subtract = name == "captured_borrow_scan"
                if size > len(data) and pos < len(data):
                    remaining = sum(data[pos:])
                    initial = remaining - 1 if subtract else (1 << 64) - remaining
                result = initial
                while pos < size:
                    byte = data[pos]
                    pos += 1
                    updated = result - byte if subtract else result + byte
                    result = updated & 0xffffffffffffffff
                    if updated != result:
                        break
            if name in ("captured_call", "captured_nested"):
                result ^= pos & 0xffffffff
            elif name == "captured_product_call" and pos < size:
                high, low = divmod(data[pos] * initial, 1 << 64)
                result, pos = low ^ high, pos + 1
            actual = read(initial, ct.byref(cursor))
            assert actual == result and cursor.position == pos, (seed, size, start, actual, result)
            assert cursor.size == size and cursor.data == (base if size else None)
            assert ct.string_at(base, 64) == data
            out.append((actual, cursor.position))
print(json.dumps(out))
"#;
    let observe = |dll: &Path, name| -> Vec<(u64, u64)> {
        let output = checked_output(
            Command::new(&python)
                .args(["-I", "-c", REPLAY])
                .arg(dll)
                .arg(name),
        );
        serde_json::from_slice(&output.stdout).unwrap()
    };
    for name in POSITIVE {
        let unit = rendered_fixture_unit(&snapshot, entry(name), name);
        assert_eq!(
            unit.lines()
                .filter(|line| line.contains("load_u8(") && !line.contains("extern"))
                .count(),
            1,
            "{unit}"
        );
        if name.ends_with("scan") {
            assert!(unit.contains("integer_carry = "), "{unit}");
        }
        let native = observe(&fixture, name);
        assert_eq!(native.len(), 512);
        check_c_fixture_unit(name, &unit, &native, |dll| observe(dll, name));
    }
    let mut target = "captured_byte";
    let mut unit = rendered_fixture_unit(&snapshot, entry(target), target);
    for name in CALLERS {
        let caller = snapshot.analyze_ir(entry(name), 64).unwrap();
        let [site] = caller.frame.call_sites.as_slice() else {
            panic!("{name}: expected one call site");
        };
        let rva = site.target_rva;
        assert_eq!(u64::from(rva), entry(target));
        if target == "captured_byte" {
            assert!(site.closed_integer_leaf);
        } else {
            assert!(site.closed_integer_summary);
        }
        assert_eq!(
            site.pointer_memory,
            Some(PointerMemory {
                reads: true,
                writes: true,
            })
        );
        let [argument] = site.arguments.as_slice() else {
            panic!("{name}: expected one modeled argument");
        };
        assert_eq!(argument.position, 2);
        assert_eq!(argument.minimum_object_size, Some(0));
        assert!(!argument.relocatable_pointer);
        unit.push_str(&rendered_fixture_unit(&snapshot, entry(name), name));
        let cursor_value = if target == "captured_byte" {
            "cursor"
        } else {
            "(uint64_t)cursor"
        };
        unit.push_str(&format!(
            "\nuint32_t aletheia_call_{rva:x}(uint64_t hole, void *cursor) {{\n    return func_{rva:x}(hole, {cursor_value});\n}}\n"
        ));
        let native = observe(&fixture, name);
        assert_eq!(native.len(), 512);
        check_c_fixture_unit(name, &unit, &native, |dll| observe(dll, name));
        target = name;
    }
    let [product, caller] = PRODUCT;
    let analysis = snapshot.analyze_ir(entry(caller), 64).unwrap();
    let [site] = analysis.frame.call_sites.as_slice() else {
        panic!("{caller}: expected one call site");
    };
    let rva = site.target_rva;
    assert_eq!(u64::from(rva), entry(product));
    assert!(site.closed_integer_leaf);
    let [factor, cursor] = site.arguments.as_slice() else {
        panic!("{caller}: expected a factor and cursor");
    };
    assert_eq!(factor.position, 1);
    assert_eq!(factor.minimum_object_size, None);
    assert_eq!(cursor.position, 2);
    assert_eq!(cursor.minimum_object_size, Some(0));
    assert!(!cursor.relocatable_pointer);
    let leaf = rendered_fixture_unit(&snapshot, entry(product), product);
    let wrapper = rendered_fixture_unit(&snapshot, entry(caller), caller);
    let unit = format!(
        "{leaf}\n{wrapper}\nuint64_t aletheia_call_{rva:x}(uint64_t factor, void *cursor) {{\n    return func_{rva:x}(factor, cursor);\n}}\n"
    );
    let native = observe(&fixture, caller);
    assert_eq!(native.len(), 512);
    check_c_fixture_unit(caller, &unit, &native, |dll| observe(dll, caller));
}

#[test]
#[ignore = "requires the MSVC x64 assembler and Windows Python"]
fn win64_recompiles_private_tagged_call_results() {
    const TARGET: &str = "tagged_cursor_read";
    const CALLERS: [&str; 2] = ["tagged_private_call", "tagged_saved_call"];
    const CONTROLS: [&str; 4] = [
        "tagged_wrong_arm",
        "tagged_tag_overwrite",
        "tagged_alias",
        "tagged_address_escape",
    ];
    let exports: Vec<_> = [TARGET]
        .into_iter()
        .chain(CALLERS)
        .chain(CONTROLS)
        .collect();
    let fixture = build_masm_fixture("ir_tagged_result", &exports, &new_scratch());
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
    let entry = |name| ast_lifts::export_rva(&snapshot, name);
    for name in CONTROLS {
        let view = render_native(&snapshot, entry(name), 96, Renderer::C);
        assert_eq!(
            view.dialect,
            Some(Dialect::Evidence),
            "{name}: {}",
            view.source
        );
    }
    let leaf = rendered_fixture_unit(&snapshot, entry(TARGET), TARGET);
    const REPLAY: &str = r#"
import ctypes as ct, json, sys

class Cursor(ct.Structure):
    _fields_ = [("data", ct.c_void_p), ("size", ct.c_uint64), ("position", ct.c_uint64)]

run = getattr(ct.WinDLL(sys.argv[1]), sys.argv[2])
run.argtypes = (ct.c_uint64, ct.POINTER(Cursor))
run.restype = ct.c_uint64
result = []
limit = (1 << 64) - 1
for seed in (0, 1, 17, 59, 89, 167, 239, 255):
    data = bytes((13 * i + seed) & 255 for i in range(64))
    storage = ct.create_string_buffer(data)
    base = ct.addressof(storage)
    for size in (0, 1, 7, 64, 1 << 32, limit):
        for start in (0, 1, 6, 7, 31, 63, limit):
            cursor = Cursor(base if size else None, size, start)
            expected = (data[start], start + 1) if start < size else (77, start)
            got = run(0, ct.byref(cursor)), cursor.position
            assert got == expected, (seed, size, start, got, expected)
            assert cursor.size == size and cursor.data == (base if size else None)
            assert ct.string_at(base, 64) == data
            result.append(got)
print(json.dumps(result))
"#;
    let python = env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into());
    for name in CALLERS {
        let analysis = snapshot.analyze_ir(entry(name), 96).unwrap();
        let [site] = analysis.frame.call_sites.as_slice() else {
            panic!("{name}: expected one local call");
        };
        let output = site.tagged_output.as_ref().expect("tagged initializer");
        assert_eq!((output.position, output.tag_offset), (1, 0));
        assert_eq!(output.initialized, [(0, 0xff01), (1, 3)].into());
        let rva = site.target_rva;
        assert_eq!(u64::from(rva), entry(TARGET));
        let wrapper = rendered_fixture_unit(&snapshot, entry(name), name);
        assert!(
            wrapper.contains("uint8_t local_") && wrapper.contains("[16];"),
            "{wrapper}"
        );
        let unit = format!(
            "{leaf}\n{wrapper}\nuint32_t aletheia_call_{rva:x}(void *output, void *cursor) {{\n    return func_{rva:x}(output, cursor);\n}}\n"
        );
        let observe = |path: &Path| -> Vec<(u64, u64)> {
            let output = checked_output(
                Command::new(&python)
                    .args(["-I", "-c", REPLAY])
                    .arg(path)
                    .arg(name),
            );
            serde_json::from_slice(&output.stdout).unwrap()
        };
        let native = observe(&fixture);
        assert_eq!(native.len(), 336);
        check_c_fixture_unit(name, &unit, &native, observe);
    }
}

#[test]
#[ignore = "requires the MSVC x64 assembler and Windows Python"]
fn win64_vector_moves_after_proved_integer_calls() {
    use aletheia_core::cancellation::Cancellation;

    const POSITIVE: [&str; 3] = [
        "packed_after_word",
        "packed_after_nested",
        "packed_branch_reload",
    ];
    const FALLBACK: [&str; 4] = [
        "packed_stale_lane",
        "packed_stale_branch",
        "packed_unproved_call",
        "packed_call_mxcsr",
    ];
    let names: Vec<_> = POSITIVE
        .into_iter()
        .chain(FALLBACK)
        .chain(["packed_word", "packed_nested_word"])
        .collect();
    let fixture = build_masm_fixture("ir_packed_calls", &names, &new_scratch());
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
    let exports = snapshot
        .pe_metadata(Cancellation::NEVER)
        .unwrap()
        .exports
        .unwrap();
    let entry = |name| {
        u64::from(
            exports
                .entries
                .iter()
                .find(|entry| entry.names.iter().any(|export| export.text == name))
                .unwrap()
                .target_rva,
        )
    };
    for name in FALLBACK {
        let report = render_native(&snapshot, entry(name), 64, Renderer::C);
        assert_eq!(report.dialect, Some(Dialect::Evidence), "{name}");
    }

    let vector = assemble_runtime_fixture("vector_memory", c_runtime::VECTOR_MEMORY_X64);
    let python = env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into());
    const REPLAY: &str = r#"
import ctypes as ct, json, sys

dll = ct.WinDLL(sys.argv[1])
name = sys.argv[2]
copy = getattr(dll, name)
copy.argtypes = (ct.c_void_p, ct.c_void_p, ct.c_uint32)
copy.restype = ct.c_uint32
out = []
for seed in range(4):
    for value in (0, 1, 0xffffffff, 0x7fffffff):
        for start in (0, 1, 4, 15):
            for destination in (0, 3, 16, 31):
                for alias in (False, True):
                    incoming = bytearray((i * 13 + seed * 37) & 255 for i in range(64))
                    outgoing = incoming if alias else bytearray((i * 71 + seed) & 255 for i in range(64))
                    first = ct.create_string_buffer(bytes(incoming))
                    second = first if alias else ct.create_string_buffer(bytes(outgoing))
                    result = copy(ct.addressof(second) + destination, ct.addressof(first) + start, value)
                    expected = (value + 1) & 0xffffffff
                    if name == "packed_branch_reload" and value == 0:
                        expected = 0
                    else:
                        incoming[start + 4:start + 8] = expected.to_bytes(4, "little")
                    outgoing[destination:destination + 16] = incoming[start:start + 16]
                    assert result == expected, (seed, value, start, destination, alias)
                    assert ct.string_at(first, 64) == incoming
                    assert ct.string_at(second, 64) == outgoing
                    out.append([result, incoming.hex(), outgoing.hex()])
print(json.dumps(out))
"#;
    for name in POSITIVE {
        let unit = rendered_fixture_unit(&snapshot, entry(name), name);
        let target = if name == "packed_after_nested" {
            entry("packed_nested_word")
        } else {
            entry("packed_word")
        };
        let hook = format!("aletheia_call_{target:x}");
        let call = unit
            .lines()
            .find(|line| line.contains(&hook) && !line.contains("extern"))
            .expect("emitted call hook");
        let load = unit[unit.find(call).unwrap()..]
            .find("load_v128(")
            .expect("post-call load");
        assert!(load > 0);
        let unit = format!(
            r#"{unit}
uint32_t {hook}(void *data, uint32_t value) {{
    uint32_t result = value + 1U;
    store_u32((uint64_t)data + 4U, result);
    return result;
}}
{vector_hooks}
"#,
            vector_hooks = c_runtime::VECTOR_MEMORY_HOOKS,
        );
        let observe = |dll: &Path| -> Vec<(u32, String, String)> {
            let output = checked_output(
                Command::new(&python)
                    .args(["-I", "-c", REPLAY])
                    .arg(dll)
                    .arg(name),
            );
            serde_json::from_slice(&output.stdout).unwrap()
        };
        let native = observe(&fixture);
        assert_eq!(native.len(), 512);
        check_linked_c_fixture_unit(
            name,
            &unit,
            &[vector.join("vector_memory.obj")],
            &native,
            observe,
        );
    }
}

#[test]
#[ignore = "requires the MSVC x64 assembler and Windows Python"]
fn win64_framed_vector_image_copy_preserves_overlapping_accesses() {
    use aletheia_core::cancellation::Cancellation;

    const COPY: &str = "framed_vector_copy";
    const MEMORY: &str = "vector_fixture_memory";
    const IMAGE_STORE: &str = "incoming_image_copy";
    const CONTROLS: [&str; 5] = [
        "framed_narrow_base",
        "framed_stack_base",
        "framed_readonly_store",
        "framed_split_store",
        "incoming_alias_copy",
    ];
    let names: Vec<_> = [COPY, MEMORY, IMAGE_STORE]
        .into_iter()
        .chain(CONTROLS)
        .collect();
    let fixture = build_masm_fixture("ir_packed_image", &names, &new_scratch());
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
    let exports = snapshot
        .pe_metadata(Cancellation::NEVER)
        .unwrap()
        .exports
        .unwrap();
    let entry = |name| {
        u64::from(
            exports
                .entries
                .iter()
                .find(|entry| entry.names.iter().any(|export| export.text == name))
                .unwrap()
                .target_rva,
        )
    };
    for control in CONTROLS {
        let fallback = render_native(&snapshot, entry(control), 64, Renderer::C);
        assert_eq!(fallback.dialect, Some(Dialect::Evidence), "{control}");
    }
    let image_store = rendered_fixture_unit(&snapshot, entry(IMAGE_STORE), IMAGE_STORE);
    assert!(image_store.contains("uint64_t arg5"));
    assert!(image_store.contains("store_v128(aletheia_image_address("));

    let buffer_function = snapshot.lift_ir(entry(MEMORY), 8).unwrap();
    let Operation::Address { address, .. } = buffer_function.instructions[0].operation else {
        panic!("fixture buffer address must use LEA");
    };
    let data_rva = u32::try_from(address.displacement - snapshot.pe.image_base).unwrap();
    let section = snapshot
        .pe
        .sections
        .iter()
        .find(|s| s.contains_rva(data_rva))
        .unwrap();
    assert!(section.writable);
    assert!(data_rva + 104 <= section.vaddr + section.vsize);
    assert!(section.vaddr + section.vsize < data_rva + 116);

    let unit = rendered_fixture_unit(&snapshot, entry(COPY), COPY);
    for offset in [8, 16, 32] {
        let rva = data_rva + offset;
        assert!(unit.contains(&format!("aletheia_image_address((uint32_t){rva:#x}ULL)")));
    }
    assert_eq!(
        unit.lines()
            .filter_map(|line| {
                let line = line.trim();
                if line.starts_with("load_v128(") {
                    Some("load")
                } else if line.starts_with("store_v128(") {
                    Some("store")
                } else if line.starts_with("aletheia_mem_inc_u64(") {
                    Some("increment")
                } else {
                    None
                }
            })
            .collect::<Vec<_>>(),
        ["load", "load", "store", "store", "increment"],
    );
    let unit = format!(
        r#"{unit}
static uint8_t vector_image[104];
__declspec(dllexport) uint8_t *{MEMORY}(void) {{ return vector_image; }}
uint64_t aletheia_image_address(uint32_t rva) {{
    return (uint64_t)(vector_image + (rva - {data_rva:#x}U));
}}
{vector_hooks}
{shift_hooks}
"#,
        vector_hooks = c_runtime::VECTOR_MEMORY_HOOKS,
        shift_hooks = c_runtime::MEMORY_SHIFT_HOOKS,
    );
    let vector = assemble_runtime_fixture("vector_memory", c_runtime::VECTOR_MEMORY_X64);
    let shifts = assemble_runtime_fixture("memory_shift", c_runtime::MEMORY_SHIFT_X64);
    let python = env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into());
    const REPLAY: &str = r#"
import ctypes as ct, json, sys

dll = ct.WinDLL(sys.argv[1])
memory = dll.vector_fixture_memory
memory.argtypes = []
memory.restype = ct.c_void_p
copy = dll.framed_vector_copy
copy.argtypes = (ct.c_void_p, ct.c_void_p)
copy.restype = None
base = memory()
size = 104
results = []
for seed in range(16):
    for offset in range(32):
        initial = bytearray((i * 13 + seed * 37) & 255 for i in range(size))
        if seed == 0:
            initial[8:16] = bytes([255]) * 8
        for alias in (True, False):
            separate = bytes((i * 17 + seed * 19) & 255 for i in range(size))
            external = ct.create_string_buffer(separate)
            input_bytes = initial if alias else separate
            expected = initial[:]
            expected[32:48] = input_bytes[offset + 48:offset + 64]
            expected[16:32] = input_bytes[offset + 32:offset + 48]
            new_counter = (int.from_bytes(initial[8:16], "little") + 1) % (1 << 64)
            expected[8:16] = new_counter.to_bytes(8, "little")
            ct.memmove(base, bytes(initial), size)
            copy(None, (base if alias else ct.addressof(external)) + offset)
            actual = ct.string_at(base, size)
            assert actual == expected, (seed, offset, alias, actual.hex(), expected.hex())
            assert ct.string_at(external, size) == separate
            results.append(actual.hex())
print(json.dumps(results))
"#;
    let observe = |dll: &Path| -> Vec<String> {
        let output = checked_output(Command::new(&python).args(["-I", "-c", REPLAY]).arg(dll));
        serde_json::from_slice(&output.stdout).unwrap()
    };
    let native = observe(&fixture);
    assert_eq!(native.len(), 1024);
    check_linked_c_fixture_unit(
        COPY,
        &unit,
        &[
            vector.join("vector_memory.obj"),
            shifts.join("memory_shift.obj"),
        ],
        &native,
        observe,
    );
}

#[test]
#[ignore = "requires the MSVC x64 assembler and Windows Python"]
fn win64_packed_memory_moves_match_masm() {
    use aletheia_core::cancellation::Cancellation;
    use aletheia_core::ir::{Address, AddressWidth, Xmm};

    const STACK: u64 = 0x8000;
    const OUTPUT: u64 = 0x9000;
    const INPUT: u64 = 0xa000;
    const MXCSR: u16 = 0x7f9d;
    const SIZE: usize = 64;
    const PAYLOADS: [u128; 4] = [
        0x0011_2233_4455_6677_8899_aabb_ccdd_eeff,
        0xfedc_ba98_7654_3210_0123_4567_89ab_cdef,
        0,
        u128::MAX,
    ];

    let forms = [
        ("copy_movaps", Xmm::Xmm0, 16, 32, true),
        ("copy_movapd", Xmm::Xmm1, 32, 16, true),
        ("copy_movdqa", Xmm::Xmm2, 16, 16, true),
        ("copy_movups", Xmm::Xmm3, 3, 9, false),
        ("copy_movupd", Xmm::Xmm4, 7, 23, false),
        ("copy_movdqu", Xmm::Xmm5, 11, 5, false),
    ];
    let names = forms.map(|(name, ..)| name);
    let fixture = build_masm_fixture("ir_packed_moves", &names, &new_scratch());
    let runtime = assemble_runtime_fixture("vector_memory", c_runtime::VECTOR_MEMORY_X64);
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
    let exports = snapshot
        .pe_metadata(Cancellation::NEVER)
        .unwrap()
        .exports
        .unwrap();
    let python = env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into());
    let native_reference = r#"
# Raw packed memory move fixture replay.
import ctypes, json, sys
function = getattr(ctypes.WinDLL(sys.argv[1]), sys.argv[2])
function.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
function.restype = None

def aligned_buffer(initial):
    raw = ctypes.create_string_buffer(len(initial) + 15)
    address = (ctypes.addressof(raw) + 15) & ~15
    ctypes.memmove(address, bytes(initial), len(initial))
    return raw, address

results = []
for initial_input, initial_output in json.loads(sys.argv[3]):
    input_storage, source = aligned_buffer(initial_input)
    output_storage, target = aligned_buffer(initial_output)
    function(target, source)
    assert ctypes.string_at(source, len(initial_input)) == bytes(initial_input)
    results.append(list(ctypes.string_at(target, len(initial_output))))
print(json.dumps(results))
"#;

    let machine = |input: (u64, Vec<u8>), output: (u64, Vec<u8>, bool)| {
        let (input_base, input_bytes) = input;
        let (output_base, output_bytes, output_writable) = output;
        let mut machine = Machine::default();
        machine
            .map_memory(STACK, 0x30_0000u64.to_le_bytes().to_vec(), false)
            .unwrap();
        machine.map_memory(input_base, input_bytes, false).unwrap();
        machine
            .map_memory(output_base, output_bytes, output_writable)
            .unwrap();
        machine.set_register(Gpr::Rsp, STACK);
        machine.set_register(Gpr::Rcx, output_base);
        machine.set_register(Gpr::Rdx, input_base);
        machine.set_mxcsr(MXCSR);
        machine
    };

    for (name, register, input_offset, output_offset, aligned) in forms {
        let entry = u64::from(
            exports
                .entries
                .iter()
                .find(|entry| entry.names.iter().any(|export| export.text == name))
                .unwrap()
                .target_rva,
        );
        let ir = snapshot.lift_ir(entry, 8).unwrap();
        let ast = leaf_ast(&snapshot, &ir);
        let [load, store, exit] = ir.instructions.as_slice() else {
            panic!("expected a load, store, and return in {name}");
        };
        let address = |base, displacement| Address {
            width: AddressWidth::W64,
            base: Some(base),
            index: None,
            scale: 1,
            displacement: displacement as u64,
        };
        assert_eq!(
            load.operation,
            Operation::LoadXmm {
                destination: register,
                address: address(Gpr::Rdx, input_offset),
                aligned,
            },
            "{name}"
        );
        assert_eq!(
            store.operation,
            Operation::StoreXmm {
                source: register,
                address: address(Gpr::Rcx, output_offset),
                aligned,
            },
            "{name}"
        );
        assert!(matches!(exit.operation, Operation::Return { .. }));

        let cases: Vec<_> = PAYLOADS
            .iter()
            .map(|payload| {
                let mut input: Vec<u8> = (0..SIZE as u8).map(|byte| byte ^ 0x5a).collect();
                input[input_offset..input_offset + 16].copy_from_slice(&payload.to_le_bytes());
                let output: Vec<u8> = (0..SIZE as u8).map(|byte| byte ^ 0xa5).collect();
                (input, output)
            })
            .collect();
        let request = serde_json::to_string(&cases).unwrap();
        let observe = |dll: &Path| -> Vec<Vec<u8>> {
            let native = checked_output(
                Command::new(&python)
                    .args(["-I", "-c", native_reference])
                    .arg(dll)
                    .arg(name)
                    .arg(&request),
            );
            serde_json::from_slice(&native.stdout).unwrap()
        };
        let observed = observe(&fixture);
        check_vector_fixture_c(&snapshot, entry, name, &runtime, &observed, observe);
        assert_eq!(observed.len(), PAYLOADS.len(), "{name}");

        for (((input, initial_output), expected), payload) in
            cases.iter().zip(observed).zip(PAYLOADS)
        {
            let mut expected_output = initial_output.clone();
            expected_output[output_offset..output_offset + 16]
                .copy_from_slice(&payload.to_le_bytes());
            assert_eq!(expected, expected_output, "{name} input {payload:#034x}");

            let result = compare_leaf(&ast, &ir, 8, || {
                let mut initial = machine(
                    (INPUT, input.clone()),
                    (OUTPUT, initial_output.clone(), true),
                );
                initial.set_xmm(register, !payload);
                initial
            })
            .unwrap()
            .machine;
            let output: Vec<u8> = (0..SIZE as u64)
                .map(|offset| result.read_memory(OUTPUT + offset, Width::W8).unwrap() as u8)
                .collect();
            assert_eq!(output, expected, "{name} input {payload:#034x}");
            assert_eq!(result.xmm(register), payload, "{name}");
            assert_eq!(result.mxcsr(), MXCSR, "{name}");
        }

        let input_end = input_offset + 16;
        let output_end = output_offset + 16;
        let input_slot = INPUT + input_offset as u64;
        let output_slot = OUTPUT + output_offset as u64;
        let result = compare_leaf(&ast, &ir, 8, || {
            machine(
                (INPUT, vec![0xfe; input_end]),
                (OUTPUT, vec![0xa5; output_end], true),
            )
        })
        .unwrap()
        .machine;
        assert_eq!(result.read_memory(output_slot + 15, Width::W8), Ok(0xfe));

        for (input_length, output_length, writable, access, address) in [
            (input_end - 1, output_end, true, "read", input_slot),
            (input_end, output_end - 1, true, "write", output_slot),
            (input_end, output_end, false, "write", output_slot),
        ] {
            assert_eq!(
                compare_leaf(&ast, &ir, 8, || {
                    machine(
                        (INPUT, vec![0; input_length]),
                        (OUTPUT, vec![0; output_length], writable),
                    )
                })
                .err(),
                Some(EvalError::Memory {
                    access,
                    address,
                    bytes: 16,
                }),
                "{name}"
            );
        }

        if aligned {
            for (input_shift, output_shift, va, address) in [
                (1, 0, load.source.va, input_slot + 1),
                (0, 1, store.source.va, output_slot + 1),
            ] {
                assert_eq!(
                    compare_leaf(&ast, &ir, 8, || {
                        machine(
                            (INPUT + input_shift, vec![0; input_end]),
                            (OUTPUT + output_shift, vec![0; output_end], true),
                        )
                    })
                    .err(),
                    Some(EvalError::MisalignedMemory {
                        va,
                        address,
                        alignment: 16,
                    }),
                    "{name}"
                );
            }
        }
        println!("{name}: {} exact native packed copies", PAYLOADS.len());
    }
}

#[test]
#[ignore = "requires the MSVC x64 C compiler and Windows Python"]
fn win64_nested_switches_match_msvc() {
    const STACK: u64 = 0x10_0000;
    const OUTPUT: u64 = 0x20_0000;
    const SAVED_RETURN: u64 = 0x31_0000;

    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ir_nested_switch.c");
    let fixture = build(&msvc_x64_cl(), &source, &new_scratch(), "/O2");
    let raw = fs::read(&fixture).unwrap();
    let snapshot = AnalysisSnapshot::from_bytes(raw.clone());
    let export = snapshot
        .function_catalog
        .candidates
        .iter()
        .find(|candidate| candidate.sources.contains(&FunctionSource::Export))
        .unwrap();
    let ir = snapshot.lift_ir(u64::from(export.rva), 500).unwrap();
    let ast = leaf_ast(&snapshot, &ir);
    let rendered = snapshot.decompile(u64::from(export.rva), 500).unwrap();
    assert_eq!(ir.jump_tables.len(), 2, "{}", rendered.source);
    assert_eq!(rendered.source.matches("switch (index_").count(), 2);
    assert_eq!(
        rendered.control_flow.unwrap().gotos,
        0,
        "{}",
        rendered.source
    );
    assert_eq!(rendered.source.matches("return eax;").count(), 17);
    assert!(ast::check::validate(ast.ast.as_ref().unwrap(), Some(&ir)).is_empty());
    assert!(ir.jump_tables.iter().all(|table| table.cases.len() == 8));
    let outer = ir
        .jump_tables
        .iter()
        .min_by_key(|table| table.guard_va)
        .unwrap();
    let case_rva = u32::try_from(outer.cases[0].target_va - snapshot.pe.image_base).unwrap();
    let section = snapshot
        .pe
        .sections
        .iter()
        .find(|section| section.contains_rva(case_rva))
        .unwrap();
    let case_offset = (section.raw_ptr + case_rva - section.vaddr) as usize;
    // Consume the shared table base, or the flags left by the dispatch add, in
    // an ordinary case. The underlying tables still recover in both controls.
    assert_eq!(
        &raw[case_offset..case_offset + 6],
        &[0x41, 0x8b, 0x00, 0x83, 0xc0, 7]
    );
    for replacement in [
        [0x44, 0x89, 0xc8, 0x83, 0xc0, 7],
        [0x41, 0x8b, 0x00, 0x83, 0xd0, 7],
    ] {
        let mut variant = raw.clone();
        variant[case_offset..case_offset + 6].copy_from_slice(&replacement);
        let snapshot = AnalysisSnapshot::from_bytes(variant);
        let rva = u64::from(export.rva);
        assert_eq!(snapshot.lift_ir(rva, 500).unwrap().jump_tables.len(), 2);
        let preview = snapshot
            .decompile_c_preview(
                rva,
                500,
                Default::default(),
                cancellation::Cancellation::NEVER,
            )
            .unwrap();
        assert_eq!(preview.decompiled.dialect, Some(Dialect::Evidence));
        assert_eq!(
            preview.engines[&aletheia_core::engines::EngineId::Decompiler]
                .value
                .as_ref()
                .unwrap()
                .refusal,
            Some(aletheia_core::decompile::CRefusal::UnresolvedTransfer)
        );
    }
    let inputs: Vec<_> = (0..=8)
        .chain([u32::MAX])
        .flat_map(|outer| {
            (0..=8).chain([u32::MAX]).flat_map(move |inner| {
                [0, 1, 0x8000_0000, u32::MAX].map(|initial| (outer, inner, initial))
            })
        })
        .collect();
    let native = replay_switch_c(
        &snapshot,
        u64::from(export.rva),
        &fixture,
        "nested_switch",
        &inputs,
    );
    assert_eq!(native.len(), inputs.len());
    for ((outer, inner, initial), (native_return, native_memory)) in
        inputs.iter().copied().zip(native)
    {
        let state = || {
            let mut model = Machine::default();
            let mut stack = vec![0; 0x48];
            stack[8..16].copy_from_slice(&SAVED_RETURN.to_le_bytes());
            model.map_memory(STACK, stack, true).unwrap();
            model
                .map_memory(OUTPUT, initial.to_le_bytes().to_vec(), true)
                .unwrap();
            for table in &ir.jump_tables {
                let entries = table
                    .cases
                    .iter()
                    .flat_map(|case| {
                        let original = &raw[case.file_offset..case.file_offset + case.bytes.len()];
                        assert_eq!(original, case.bytes);
                        original.iter().copied()
                    })
                    .collect();
                model.map_memory(table.table_va, entries, false).unwrap();
            }
            model.set_register(Gpr::Rsp, STACK + 8);
            model.set_register(Gpr::Rcx, 0x1234_5678_0000_0000 | u64::from(outer));
            model.set_register(Gpr::Rdx, 0x9876_5432_0000_0000 | u64::from(inner));
            model.set_register(Gpr::R8, OUTPUT);
            model
        };
        let result = compare_leaf(&ast, &ir, 100, state).unwrap_or_else(|error| {
            panic!("outer {outer}, inner {inner}, value {initial}: {error}")
        });
        assert_eq!(result.machine.register(Gpr::Rax) as u32, native_return);
        assert_eq!(
            result.machine.read_memory(OUTPUT, Width::W32).unwrap() as u32,
            native_memory
        );
        let indexes: Vec<_> = result
            .switches
            .iter()
            .map(|outcome| outcome.case_index)
            .collect();
        let expected = [
            Some(outer).filter(|&value| value < 8),
            Some(inner).filter(|&value| outer == 3 && value < 8),
        ];
        assert!(indexes.into_iter().eq(expected.into_iter().flatten()));
    }
    println!(
        "/O2 nested switch: {} native comparisons across both selectors and bounds",
        inputs.len()
    );
}

#[test]
#[ignore = "requires the MSVC x64 C compiler and Windows Python"]
fn win64_remapped_switch_matches_msvc() {
    const STACK: u64 = 0x10_0000;
    const OUTPUT: u64 = 0x20_0000;
    const SAVED_RETURN: u64 = 0x31_0000;

    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ir_mapped_switch.c");
    let fixture = build(&msvc_x64_cl(), &source, &new_scratch(), "/O2");
    let raw = fs::read(&fixture).unwrap();
    let snapshot = AnalysisSnapshot::from_bytes(raw.clone());
    let export = snapshot
        .function_catalog
        .candidates
        .iter()
        .find(|candidate| candidate.sources.contains(&FunctionSource::Export))
        .unwrap();
    let function = snapshot.lift_ir(u64::from(export.rva), 500).unwrap();
    let [table] = function.jump_tables.as_slice() else {
        panic!("{:?}", function.warnings)
    };
    assert_eq!(table.cases.len(), 27);
    assert_eq!(table.cases[0].entry_va, table.cases[5].entry_va);
    assert_eq!(Some(table.cases[1].target_va), table.default_va);
    let code = snapshot
        .pe
        .sections
        .iter()
        .find(|section| section.contains_rva(export.rva))
        .unwrap();
    let file_start = code.raw_ptr as usize;
    let code_base = snapshot.pe.image_base + u64::from(code.vaddr);
    let code_bytes = &raw[file_start..file_start + code.raw_size as usize];
    for case in &table.cases {
        let remap = case.remap.as_ref().expect("MSVC selector lookup");
        assert_eq!(raw[remap.file_offset..remap.file_offset + 1], remap.bytes);
        assert_eq!(raw[case.file_offset..case.file_offset + 4], case.bytes);
        assert_eq!(case.entry_va, table.table_va + u64::from(remap.slot) * 4);
    }
    let rendered = render_native(&snapshot, u64::from(export.rva), 500, Renderer::Legacy);
    assert!(
        rendered
            .source
            .contains(&format!("case 1: goto L_{:x};", table.default_va.unwrap()))
    );
    let rendered = snapshot.decompile(u64::from(export.rva), 500).unwrap();
    let default = table.default_va.unwrap();
    let mut labels = rendered
        .source
        .lines()
        .map(str::trim)
        .skip_while(|line| *line != "case 1:");
    let mut aliases = table
        .cases
        .iter()
        .filter(|case| case.target_va == default)
        .peekable();
    while let Some(case) = aliases.next() {
        let suffix = if aliases.peek().is_none() { " {" } else { "" };
        let expected = format!("case {}:{suffix}", case.index);
        assert_eq!(
            labels.next(),
            Some(expected.as_str()),
            "{}",
            rendered.source
        );
    }
    assert_eq!(labels.next(), Some("break;"), "{}", rendered.source);
    assert_eq!(rendered.source.matches("mem32(rdx) = 0x4d2;").count(), 1);
    let evidence = snapshot
        .decompile_with_renderer(
            u64::from(export.rva),
            500,
            Default::default(),
            Renderer::Ast,
            aletheia_core::cancellation::Cancellation::NEVER,
        )
        .unwrap();
    let inputs: Vec<_> = (0..=28)
        .chain([u32::MAX])
        .flat_map(|selector| [0, 1, 0x8000_0000, u32::MAX].map(|initial| (selector, initial)))
        .collect();
    let native = replay_switch_c(
        &snapshot,
        u64::from(export.rva),
        &fixture,
        "mapped_switch",
        &inputs,
    );
    assert_eq!(native.len(), inputs.len());
    for ((selector, initial), (native_return, native_memory)) in inputs.iter().copied().zip(native)
    {
        let state = || {
            let mut model = Machine::default().with_memory_write_trace();
            model
                .map_memory(STACK, SAVED_RETURN.to_le_bytes().to_vec(), false)
                .unwrap();
            model
                .map_memory(OUTPUT, initial.to_le_bytes().to_vec(), true)
                .unwrap();
            model
                .map_memory(code_base, code_bytes.to_vec(), false)
                .unwrap();
            model.set_register(Gpr::Rsp, STACK);
            model.set_register(Gpr::Rcx, 0xabcd_ef12_0000_0000 | u64::from(selector));
            model.set_register(Gpr::Rdx, OUTPUT);
            model
        };
        let result = state()
            .run(&function, 100)
            .unwrap_or_else(|error| panic!("selector {selector}, input {initial}: {error}"));
        let ast = aletheia_core::decompile::eval::run(
            evidence.ast.as_ref().unwrap(),
            state(),
            512,
            aletheia_core::cancellation::Cancellation::NEVER,
        )
        .unwrap_or_else(|error| {
            panic!(
                "selector {selector}, input {initial}: {error}\n{}",
                evidence.source
            )
        });
        assert_eq!(ast.return_value, Some(u64::from(native_return)));
        assert_eq!(ast.branches, result.branches);
        assert_eq!(ast.switches, result.switches);
        assert_eq!(ast.machine.memory_writes(), result.machine.memory_writes());
        assert_eq!(result.machine.register(Gpr::Rax) as u32, native_return);
        assert_eq!(
            result.machine.read_memory(OUTPUT, Width::W32).unwrap() as u32,
            native_memory
        );
        if let Some(case) = table.cases.get(selector as usize) {
            let [edge] = result.switches.as_slice() else {
                panic!("one case for {selector}")
            };
            assert_eq!(edge.case_index, selector);
            assert_eq!(
                edge.remapped_slot,
                case.remap.as_ref().map(|remap| remap.slot)
            );
            assert_eq!(edge.target_va, case.target_va);
        } else {
            assert!(result.switches.is_empty());
            assert!(
                result
                    .branches
                    .iter()
                    .any(|branch| branch.taken && Some(branch.next_va) == table.default_va)
            );
        }
    }
    println!(
        "/O2 remapped switch: {} native comparisons across shared targets, gaps, and bounds",
        inputs.len()
    );
}

#[test]
#[ignore = "requires the MSVC x64 C compiler and Windows Python"]
fn win64_record_layout_and_behavior_match_msvc() {
    use aletheia_core::ir::frame::{AccessKind, RegionEvidence, UnwindReport};

    const STACK: u64 = 0x10_0000;
    const RSP: u64 = STACK + 0x88;
    const OBJECT: u64 = 0x20_0000;
    const SAVED_RETURN: u64 = 0x31_0000;
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ir_record.c");
    let compiler = msvc_x64_cl();
    let scratch = new_scratch();
    let inputs: Vec<_> = [0_u16, 1, 0x8000, u16::MAX]
        .into_iter()
        .flat_map(|flags| {
            [0_u64, 1, 0x8000_0000_1234_5678, u64::MAX]
                .into_iter()
                .flat_map(move |payload| {
                    [0_u32, 1, 0x8000_0000, u32::MAX].map(|count| {
                        let mut bytes = [0xa5_u8; 24];
                        bytes[..2].copy_from_slice(&flags.to_le_bytes());
                        bytes[8..16].copy_from_slice(&payload.to_le_bytes());
                        bytes[16..20].copy_from_slice(&count.to_le_bytes());
                        bytes
                    })
                })
        })
        .collect();
    for optimization in ["/Od", "/O2"] {
        let directory = scratch.join(&optimization[1..]);
        fs::create_dir(&directory).unwrap();
        let fixture = build(&compiler, &source, &directory, optimization);
        let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
        let export = snapshot
            .function_catalog
            .candidates
            .iter()
            .find(|candidate| candidate.sources.contains(&FunctionSource::Export))
            .unwrap();
        let address = u64::from(export.rva);
        let analysis = snapshot.analyze_ir(address, 300).unwrap();
        let ast = leaf_ast(&snapshot, &analysis.ir);
        if optimization == "/Od" {
            assert!(matches!(
                analysis.frame.unwind,
                UnwindReport::Matched { .. }
            ));
        }
        let rendered = snapshot.decompile(address, 300).unwrap();
        let [layout] = analysis.frame.argument_layouts.as_slice() else {
            panic!("{optimization}: {}", rendered.source)
        };
        assert_eq!((layout.position, layout.minimum_size), (1, 20));
        assert_eq!(
            layout
                .regions
                .iter()
                .map(|region| (region.offset, region.size))
                .collect::<Vec<_>>(),
            [(0, 2), (2, 6), (8, 8), (16, 4)]
        );
        assert!(matches!(
            layout.regions[1].evidence,
            RegionEvidence::Unobserved
        ));
        assert!(rendered.source.contains("(struct arg1_layout *arg1)"));
        for (region, width) in [
            (&layout.regions[0], Width::W16),
            (&layout.regions[2], Width::W64),
            (&layout.regions[3], Width::W32),
        ] {
            let RegionEvidence::Field {
                width: observed,
                accesses,
            } = &region.evidence
            else {
                panic!("expected a field at {}", region.offset)
            };
            assert_eq!(*observed, width);
            assert!(
                accesses
                    .iter()
                    .any(|access| access.kind == AccessKind::Read)
            );
            for access in accesses {
                let location = rendered
                    .source_locations
                    .iter()
                    .find(|location| location.address == access.source.va)
                    .unwrap();
                let line = rendered.source.lines().nth(location.line - 1).unwrap();
                assert!(
                    line.contains(&format!("arg1_view->field_{:02x}", region.offset)),
                    "{line}"
                );
            }
        }
        let RegionEvidence::Field { accesses, .. } = &layout.regions[3].evidence else {
            unreachable!()
        };
        assert!(
            accesses
                .iter()
                .any(|access| access.kind == AccessKind::Write)
        );
        let python = env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into());
        let observed = checked_output(
            Command::new(python)
                .args(["-I", "-c", RECORD_REFERENCE])
                .arg(&fixture)
                .arg(serde_json::to_string(&inputs).unwrap()),
        );
        let native: Vec<(u32, Vec<u8>)> = serde_json::from_slice(&observed.stdout).unwrap();
        assert_eq!(native.len(), inputs.len());
        for (initial, (return_value, object)) in inputs.iter().zip(native) {
            let mut stack = vec![0; 0x100];
            stack[0x88..0x90].copy_from_slice(&SAVED_RETURN.to_le_bytes());
            let state = || {
                let mut model = Machine::default();
                model.map_memory(STACK, stack.clone(), true).unwrap();
                model.map_memory(OBJECT, initial.to_vec(), true).unwrap();
                model.set_register(Gpr::Rsp, RSP);
                model.set_register(Gpr::Rcx, OBJECT);
                model
            };
            let result = compare_leaf(&ast, &analysis.ir, 120, state).unwrap();
            assert_eq!(result.machine.register(Gpr::Rax) as u32, return_value);
            let actual: Vec<_> = (0..24)
                .map(|offset| {
                    result
                        .machine
                        .read_memory(OBJECT + offset, Width::W8)
                        .unwrap() as u8
                })
                .collect();
            assert_eq!(actual, object);
        }
        println!(
            "{optimization} record: {} native comparisons, three fields and a six-byte gap",
            inputs.len()
        );
    }
}

#[test]
#[ignore = "requires the MSVC x64 C compiler and Windows Python"]
fn win64_indexed_type_evidence_and_behavior_match_msvc() {
    use aletheia_core::ir::frame::AccessKind;

    const STACK: u64 = 0x10_0000;
    const RSP: u64 = STACK + 0x88;
    const OBJECT: u64 = 0x20_0000;
    const SAVED_RETURN: u64 = 0x31_0000;
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ir_indexed.c");
    let compiler = msvc_x64_cl();
    let scratch = new_scratch();
    let inputs: Vec<_> = (0_u32..=18)
        .chain([u32::MAX])
        .flat_map(|index| {
            [0_u16, 1, 0x8000, u16::MAX].map(|increment| {
                let mut bytes = vec![0xa5; 48];
                for (i, element) in bytes[8..42].as_chunks_mut::<2>().0.iter_mut().enumerate() {
                    element.copy_from_slice(&(0xfff0_u16.wrapping_add(i as u16)).to_le_bytes());
                }
                (index, increment, bytes)
            })
        })
        .collect();
    for optimization in ["/Od", "/O2"] {
        let directory = scratch.join(&optimization[1..]);
        fs::create_dir(&directory).unwrap();
        let fixture = build(&compiler, &source, &directory, optimization);
        let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
        let export = snapshot
            .function_catalog
            .candidates
            .iter()
            .find(|candidate| candidate.sources.contains(&FunctionSource::Export))
            .unwrap();
        let address = u64::from(export.rva);
        let analysis = snapshot.analyze_ir(address, 300).unwrap();
        let ast = leaf_ast(&snapshot, &analysis.ir);
        let rendered = snapshot.decompile(address, 300).unwrap();
        let [indexed] = analysis.frame.indexed_arguments.as_slice() else {
            panic!("{optimization}: {}", rendered.source)
        };
        assert_eq!(
            (
                indexed.position,
                indexed.offset,
                indexed.stride,
                indexed.element_width
            ),
            (1, 8, 2, Some(Width::W16))
        );
        let [load, store] = indexed.accesses.as_slice() else {
            panic!("{optimization}: expected one load and one store")
        };
        assert_eq!(
            (load.access.kind, store.access.kind),
            (AccessKind::Read, AccessKind::Write)
        );
        assert_eq!(
            load.access.source == load.index.source,
            optimization == "/O2"
        );
        assert_ne!(store.access.source, store.index.source);
        for access in [load, store] {
            let location = rendered
                .source_locations
                .iter()
                .find(|location| location.address == access.access.source.va)
                .unwrap();
            assert!(
                rendered
                    .source
                    .lines()
                    .nth(location.line - 1)
                    .unwrap()
                    .contains("uint16_t *")
            );
        }
        let python = env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into());
        let observed = checked_output(
            Command::new(python)
                .args(["-I", "-c", INDEXED_REFERENCE])
                .arg(&fixture)
                .arg(serde_json::to_string(&inputs).unwrap()),
        );
        let native: Vec<(u32, Vec<u8>)> = serde_json::from_slice(&observed.stdout).unwrap();
        assert_eq!(native.len(), inputs.len());
        for ((index, increment, bytes), (return_value, object)) in inputs.iter().zip(native) {
            let mut stack = vec![0; 0x100];
            stack[0x88..0x90].copy_from_slice(&SAVED_RETURN.to_le_bytes());
            let state = || {
                let mut model = Machine::default();
                model.map_memory(STACK, stack.clone(), true).unwrap();
                model.map_memory(OBJECT, bytes.clone(), true).unwrap();
                model.set_register(Gpr::Rsp, RSP);
                model.set_register(Gpr::Rcx, OBJECT);
                model.set_register(Gpr::Rdx, 0x12ab_0000_0000_0000 | u64::from(*index));
                model.set_register(Gpr::R8, 0x13aa_0a0a_ffff_0000 | u64::from(*increment));
                model
            };
            let result = compare_leaf(&ast, &analysis.ir, 120, state).unwrap();
            assert_eq!(result.machine.register(Gpr::Rax) as u32, return_value);
            let actual: Vec<_> = (0..48)
                .map(|offset| {
                    result
                        .machine
                        .read_memory(OBJECT + offset, Width::W8)
                        .unwrap() as u8
                })
                .collect();
            assert_eq!(actual, object);
        }
        println!(
            "{optimization} indexed: {} native comparisons across all elements, bounds, and writes",
            inputs.len()
        );
    }
}

#[test]
#[ignore = "requires the MSVC x64 C compiler and Windows Python"]
fn win64_pointer_paths_and_indexed_child_behavior_match_msvc() {
    const STACK: u64 = 0x10_0000;
    const RSP: u64 = STACK + 0xc8;
    const ROOT: u64 = 0x20_0000;
    const CHILD: u64 = 0x21_0000;
    const VALUES: u64 = 0x22_0000;
    const SAVED_RETURN: u64 = 0x31_0000;
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ir_pointer_tree.c");
    let compiler = msvc_x64_cl();
    let scratch = new_scratch();
    let inputs: Vec<_> = (0_u32..=5)
        .chain([u32::MAX])
        .flat_map(|index| {
            [0_u32, 1, 0x8000_0000, u32::MAX]
                .into_iter()
                .flat_map(move |increment| {
                    [0x19_u8, 0xfb].map(|seed| {
                        (
                            index,
                            increment,
                            [seed; 16],
                            [seed.rotate_left(3); 16],
                            [!seed; 24],
                        )
                    })
                })
        })
        .collect();
    for optimization in ["/Od", "/O2"] {
        let directory = scratch.join(&optimization[1..]);
        fs::create_dir(&directory).unwrap();
        let fixture = build(&compiler, &source, &directory, optimization);
        let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
        let export = snapshot
            .function_catalog
            .candidates
            .iter()
            .find(|candidate| candidate.sources.contains(&FunctionSource::Export))
            .unwrap();
        let address = u64::from(export.rva);
        let analysis = snapshot.analyze_ir(address, 350).unwrap();
        let ast = leaf_ast(&snapshot, &analysis.ir);
        let rendered = snapshot.decompile(address, 350).unwrap();
        let [child, values] = analysis.frame.pointer_layouts.as_slice() else {
            panic!("{optimization}: {}", rendered.source)
        };
        assert_eq!((child.position, child.minimum_size), (1, 16));
        assert_eq!((values.position, values.minimum_size), (1, 24));
        assert_eq!(child.path, values.path[..1]);
        assert_eq!(
            values
                .path
                .iter()
                .map(|step| step.offset)
                .collect::<Vec<_>>(),
            [8, 8]
        );
        let [indexed] = analysis.frame.indexed_arguments.as_slice() else {
            panic!("no indexed child at {optimization}")
        };
        assert_eq!(
            (
                indexed.position,
                indexed.offset,
                indexed.stride,
                indexed.element_width
            ),
            (1, 4, 2, Some(Width::W16))
        );
        assert_eq!(indexed.pointer_path, values.path);
        assert!(
            rendered
                .source
                .contains(&format!("struct ptr_{:x}_layout", values.path[1].source.va))
        );
        for step in &values.path {
            assert!(
                rendered
                    .source_locations
                    .iter()
                    .any(|location| location.address == step.source.va)
            );
        }
        let python = env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into());
        let observed = checked_output(
            Command::new(python)
                .args(["-I", "-c", TREE_REFERENCE])
                .arg(&fixture)
                .arg(serde_json::to_string(&inputs).unwrap()),
        );
        let native: Vec<(u32, Vec<u8>, bool)> = serde_json::from_slice(&observed.stdout).unwrap();
        assert_eq!(native.len(), inputs.len());
        for (
            (index, increment, raw_root, raw_child, raw_values),
            (return_value, expected, parents_unchanged),
        ) in inputs.iter().zip(native)
        {
            assert!(parents_unchanged);
            let mut root = *raw_root;
            root[8..].copy_from_slice(&CHILD.to_le_bytes());
            let mut child = *raw_child;
            child[8..].copy_from_slice(&VALUES.to_le_bytes());
            let mut stack = vec![0; 0x110];
            stack[0xc8..0xd0].copy_from_slice(&SAVED_RETURN.to_le_bytes());
            let state = || {
                let mut model = Machine::default();
                model.map_memory(STACK, stack.clone(), true).unwrap();
                model.map_memory(ROOT, root.to_vec(), false).unwrap();
                model.map_memory(CHILD, child.to_vec(), false).unwrap();
                model.map_memory(VALUES, raw_values.to_vec(), true).unwrap();
                model.set_register(Gpr::Rsp, RSP);
                model.set_register(Gpr::Rcx, ROOT);
                model.set_register(Gpr::Rdx, 0xab_0000_0000 | u64::from(*index));
                model.set_register(Gpr::R8, 0xab_0000_0000 | u64::from(*increment));
                model
            };
            let result = compare_leaf(&ast, &analysis.ir, 200, state).unwrap();
            assert_eq!(result.machine.register(Gpr::Rax) as u32, return_value);
            let actual: Vec<_> = (0..24)
                .map(|offset| {
                    result
                        .machine
                        .read_memory(VALUES + offset, Width::W8)
                        .unwrap() as u8
                })
                .collect();
            assert_eq!(actual, expected);
        }
        println!(
            "{optimization} pointer tree: {} native comparisons, two pointer loads and one indexed child",
            inputs.len()
        );
    }
}

#[test]
#[ignore = "requires the MSVC x64 C compiler and Windows Python"]
fn recover_win64_stack_local_fields_from_msvc() {
    use aletheia_core::ir::frame::{AccessKind, RegionEvidence, UnwindReport};

    const STACK: u64 = 0x10_0000;
    const RSP: u64 = STACK + 0x108;
    const OUTPUT: u64 = 0x20_0000;
    const SAVED_RETURN: u64 = 0x31_0000;
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ir_stack_record.c");
    let compiler = msvc_x64_cl();
    let scratch = new_scratch();
    let inputs: Vec<_> = [0_u16, 1, 0x8000, u16::MAX]
        .into_iter()
        .flat_map(|flags| {
            [0_u64, 1, 0x8000_0000_1234_5678, u64::MAX]
                .into_iter()
                .flat_map(move |payload| {
                    [0_u32, 1, 0x8000_0000, u32::MAX].map(|count| (flags, payload, count))
                })
        })
        .collect();
    for optimization in ["/Od", "/O2"] {
        let directory = scratch.join(&optimization[1..]);
        fs::create_dir(&directory).unwrap();
        let fixture = build(&compiler, &source, &directory, optimization);
        let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
        let export = snapshot
            .function_catalog
            .candidates
            .iter()
            .find(|candidate| candidate.sources.contains(&FunctionSource::Export))
            .unwrap();
        let address = u64::from(export.rva);
        let analysis = snapshot.analyze_ir(address, 350).unwrap();
        let ast = leaf_ast(&snapshot, &analysis.ir);
        assert!(matches!(
            analysis.frame.unwind,
            UnwindReport::Matched { .. }
        ));
        let rendered = snapshot.decompile(address, 350).unwrap();
        let [layout] = analysis.frame.stack_layouts.as_slice() else {
            panic!("{optimization}: {}", rendered.source)
        };
        assert!(layout.entry_offset < 0);
        assert_eq!(layout.minimum_size, 20);
        assert_eq!(
            layout
                .regions
                .iter()
                .map(|region| (region.offset, region.size))
                .collect::<Vec<_>>(),
            [(0, 2), (2, 6), (8, 8), (16, 4)]
        );
        assert!(matches!(
            layout.regions[1].evidence,
            RegionEvidence::Unobserved
        ));
        let tag = format!("local_{:x}_layout", layout.base.va);
        let mut supported = 0;
        for region in &layout.regions {
            if let RegionEvidence::Field { accesses, .. } = &region.evidence {
                assert!(
                    accesses
                        .iter()
                        .any(|access| access.kind == AccessKind::Read)
                );
                assert!(
                    accesses
                        .iter()
                        .any(|access| access.kind == AccessKind::Write)
                );
                for access in accesses {
                    let location = rendered
                        .source_locations
                        .iter()
                        .find(|location| location.address == access.source.va)
                        .unwrap();
                    let line = rendered.source.lines().nth(location.line - 1).unwrap();
                    assert!(
                        line.contains(&format!("struct {tag}"))
                            && line.contains(&format!("field_{:02x}", region.offset))
                    );
                    supported += 1;
                }
            }
        }
        assert_eq!(supported, 6);
        let python = env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into());
        let observed = checked_output(
            Command::new(python)
                .args(["-I", "-c", STACK_RECORD_REFERENCE])
                .arg(&fixture)
                .arg(serde_json::to_string(&inputs).unwrap()),
        );
        let native: Vec<(u32, [u64; 3])> = serde_json::from_slice(&observed.stdout).unwrap();
        assert_eq!(native.len(), inputs.len());
        for ((flags, payload, count), (return_value, expected)) in inputs.iter().zip(native) {
            let result = compare_leaf(&ast, &analysis.ir, 250, || {
                let mut stack = vec![0xa5; 0x180];
                stack[0x108..0x110].copy_from_slice(&SAVED_RETURN.to_le_bytes());
                let mut model = Machine::default();
                model.map_memory(STACK, stack, true).unwrap();
                model.map_memory(OUTPUT, vec![0; 24], true).unwrap();
                model.set_register(Gpr::Rsp, RSP);
                model.set_register(Gpr::Rcx, 0x1234_5678_ffff_0000 | u64::from(*flags));
                model.set_register(Gpr::Rdx, *payload);
                model.set_register(Gpr::R8, 0x0bad_0000_0000 | u64::from(*count));
                model.set_register(Gpr::R9, OUTPUT);
                model
            })
            .unwrap();
            assert_eq!(result.machine.register(Gpr::Rax) as u32, return_value);
            let object = RSP.checked_add_signed(layout.entry_offset).unwrap();
            for (index, (offset, width)) in [(0, Width::W16), (8, Width::W64), (16, Width::W32)]
                .into_iter()
                .enumerate()
            {
                assert_eq!(
                    result
                        .machine
                        .read_memory(OUTPUT + (index as u64) * 8, Width::W64)
                        .unwrap(),
                    expected[index]
                );
                assert_eq!(
                    result.machine.read_memory(object + offset, width).unwrap(),
                    expected[index]
                );
            }
            for gap in 2..8 {
                assert_eq!(
                    result.machine.read_memory(object + gap, Width::W8).unwrap(),
                    0xa5
                );
            }
        }
        println!(
            "{optimization} stack record: {} native comparisons, three local fields and separate output",
            inputs.len()
        );
    }
}

#[test]
#[ignore = "requires the MSVC x64 C compiler and linker"]
fn matched_pdb_binds_local_tail_calls_without_absorbing_callee_code() {
    use aletheia_core::cli::report::{Request, analyze_path};
    use aletheia_core::ir::Target;

    let compiler = msvc_x64_cl();
    let sources = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let scratch = new_scratch();
    let dll = build_fixture(
        &compiler,
        &sources.join("ir_pdb_tail.c"),
        &scratch,
        "/O2",
        true,
        &[],
        &[],
    );
    let other = build_fixture(
        &compiler,
        &sources.join("ir_record.c"),
        &scratch,
        "/O2",
        true,
        &[],
        &[],
    );
    let image = AnalysisSnapshot::from_bytes(fs::read(&dll).unwrap());
    let exports = image
        .pe_metadata(cancellation::Cancellation::NEVER)
        .unwrap()
        .exports
        .unwrap();
    let address = |symbol| {
        exports
            .entries
            .iter()
            .find(|export| export.names.iter().any(|name| name.text == symbol))
            .unwrap()
            .target_rva
    };
    let rva = address("tail_wrapper");
    let mut request = Request {
        address: u64::from(rva),
        count: 128,
        ir: true,
        c_preview: true,
        ..Default::default()
    };
    let unscoped = analyze_path(&dll, &request);
    assert!(unscoped.errors.is_empty(), "{:?}", unscoped.errors);

    request.pdb = Some(dll.with_extension("pdb"));
    request.validate = Some(64);
    let scoped = analyze_path(&dll, &request);
    assert!(scoped.errors.is_empty(), "{:?}", scoped.errors);
    let procedure = &scoped.debug_types.as_ref().unwrap().procedure;
    assert_eq!(procedure.name, "tail_wrapper");
    let start = image.pe.image_base + u64::from(rva);
    let end = start + u64::from(procedure.byte_size);
    let view = scoped.disassembly.as_ref().unwrap();
    assert!(
        view.instructions
            .iter()
            .all(|i| i.address >= start && i.end() <= end)
    );
    let instructions = &scoped.ir.as_ref().unwrap().instructions;
    assert_eq!(view.instructions.len(), instructions.len());
    let tail = instructions.last().unwrap();
    let Operation::Jump {
        target: Target::Direct { va: helper },
    } = tail.operation
    else {
        panic!("expected the MSVC tail jump, got {:?}", tail.operation);
    };
    assert!(!(start..end).contains(&helper));
    assert!(
        view.references
            .iter()
            .any(|edge| edge.source == tail.source.va && edge.target == helper && edge.code_target)
    );
    assert!(
        unscoped
            .ir
            .as_ref()
            .unwrap()
            .instructions
            .iter()
            .any(|i| i.source.va == helper)
    );
    let output = scoped.decompiled.as_ref().unwrap();
    assert_eq!(output.dialect, Some(Dialect::C), "{output:?}");
    let hook = format!("aletheia_call_{:x}(", helper - image.pe.image_base);
    assert!(
        output
            .source
            .lines()
            .any(|line| line.trim_start().starts_with("return ") && line.contains(&hook))
    );
    assert_eq!(scoped.validation.as_ref().unwrap().matched_inputs, 64);
    let [site] = scoped.win64_frame.as_ref().unwrap().call_sites.as_slice() else {
        panic!("missing local tail call site");
    };
    assert!(site.tail && site.closed_integer_leaf);
    assert_eq!(site.target_va, helper);

    // The IR binding comes from the original jump, so a changed AST target must diverge.
    let mut altered = output.ast.clone().unwrap();
    let relocated = altered
        .exprs
        .iter_mut()
        .find_map(|expr| match &mut expr.kind {
            ast::ExprKind::Intrinsic {
                native: Some(ast::NativeIntrinsic::LocalTailCall { target_va, .. }),
                ..
            } => Some(target_va),
            _ => None,
        })
        .unwrap();
    *relocated += 1;
    let result = eval::validate(
        &altered,
        scoped.ir.as_ref().unwrap(),
        1,
        cancellation::Cancellation::NEVER,
    )
    .unwrap();
    assert!(matches!(result.outcome, eval::Outcome::Diverged { .. }));

    request.address = u64::from(address("tail_remainder"));
    let remainder = analyze_path(&dll, &request);
    assert!(remainder.errors.is_empty(), "{:?}", remainder.errors);
    assert_eq!(
        remainder.debug_types.as_ref().unwrap().procedure.name,
        "tail_remainder"
    );
    let output = remainder.decompiled.as_ref().unwrap();
    assert_eq!(output.dialect, Some(Dialect::C), "{output:?}");
    assert!(output.source.contains(" % "));
    let [site] = remainder
        .win64_frame
        .as_ref()
        .unwrap()
        .call_sites
        .as_slice()
    else {
        panic!("missing remainder tail call site");
    };
    assert!(site.tail && site.closed_integer_leaf);
    assert_eq!(site.target_va, helper);
    assert_eq!(remainder.validation.as_ref().unwrap().matched_inputs, 64);

    request.address = u64::from(address("tail_fifth"));
    let fifth = analyze_path(&dll, &request);
    let output = fifth.decompiled.as_ref().unwrap();
    assert_eq!(output.dialect, Some(Dialect::C), "{output:?}");
    assert_eq!(fifth.validation.as_ref().unwrap().matched_inputs, 64);
    let [site] = fifth.win64_frame.as_ref().unwrap().call_sites.as_slice() else {
        panic!("missing stack argument tail call site");
    };
    let [arg] = site.stack_arguments.as_slice() else {
        panic!("missing fifth argument");
    };
    assert!(site.tail && site.closed_integer_leaf);
    assert_eq!(
        (
            arg.position,
            arg.caller_rsp_offset,
            arg.caller_entry_offset,
            arg.width
        ),
        (5, 40, Some(40), Width::W64)
    );
    assert_eq!(arg.value, aletheia_core::ir::calls::ValueOrigin::Forwarded);
    assert!(output.source.contains("arg5"));

    request.validate = None;
    for name in ["tail_store", "tail_replace_fifth"] {
        request.address = u64::from(address(name));
        let report = analyze_path(&dll, &request);
        let output = report.decompiled.as_ref().unwrap();
        assert_eq!(output.dialect, Some(Dialect::Evidence), "{name}");
        let tail = report.ir.as_ref().unwrap().instructions.last().unwrap();
        let Operation::Jump {
            target: Target::Direct { va: target },
        } = tail.operation
        else {
            panic!("expected the direct tail jump for {name}");
        };
        assert!(output.ast.as_ref().unwrap().stmts.iter().any(|statement| {
            matches!(statement.kind, ast::StmtKind::TailTransfer { target_va } if target_va == target)
        }), "{name}: {output:?}");
        assert!(
            report
                .ir
                .as_ref()
                .unwrap()
                .instructions
                .iter()
                .all(|instruction| instruction.source.va != target)
        );
        let unscoped = analyze_path(
            &dll,
            &Request {
                pdb: None,
                ..request.clone()
            },
        );
        assert!(
            unscoped
                .ir
                .as_ref()
                .unwrap()
                .instructions
                .iter()
                .any(|instruction| instruction.source.va == target)
        );
    }

    request.address = u64::from(rva);
    request.pdb = Some(other.with_extension("pdb"));
    let mismatched = analyze_path(&dll, &request);
    assert!(mismatched.debug_types.is_none());
    assert!(
        mismatched
            .errors
            .iter()
            .any(|error| error.stage == "debug_types")
    );
    assert_eq!(mismatched.ir.unwrap(), unscoped.ir.unwrap());
}

#[test]
#[ignore = "requires the MSVC x64 C compiler and linker"]
fn matched_pdb_c_preview_recovers_signed_signature_and_narrow_local() {
    use aletheia_core::cli::report::{Request, analyze_path};

    let scratch = new_scratch();
    let source = scratch.join("typed_copy.c");
    fs::write(
        &source,
        "__declspec(dllexport) int typed_copy(int value) { return value; }\n",
    )
    .unwrap();
    let dll = build_fixture(&msvc_x64_cl(), &source, &scratch, "/O2", true, &[], &[]);
    let image = AnalysisSnapshot::from_bytes(fs::read(&dll).unwrap());
    let rva = ast_lifts::export_rva(&image, "typed_copy");
    let request = Request {
        address: rva,
        c_preview: true,
        count: 64,
        ..Default::default()
    };
    let stripped = analyze_path(&dll, &request).decompiled.unwrap();
    let view = analyze_path(
        &dll,
        &Request {
            pdb: Some(dll.with_extension("pdb")),
            validate: Some(64),
            ..request
        },
    );
    assert!(view.errors.is_empty(), "{:?}", view.errors);
    assert_eq!(view.validation.unwrap().matched_inputs, 64);
    let view = view.decompiled.unwrap();
    assert_eq!(view.dialect, Some(Dialect::C), "{}", view.source);
    let tree = view.ast.as_ref().unwrap();
    assert_eq!(
        tree.signature.result.as_ref().unwrap().display.as_deref(),
        Some("int32_t"),
    );
    assert!(view.source.contains("(int32_t in_arg1)"), "{}", view.source);
    assert!(
        view.source.contains("uint32_t arg1 = (uint32_t)in_arg1;"),
        "{}",
        view.source
    );
    let arg = tree.signature.parameters[0];
    assert!(view.tokens.iter().any(|token| {
        &view.source[token.start..token.start + token.len] == "arg1" && token.var == Some(arg)
    }));
    assert!(
        view.tokens
            .iter()
            .filter(|token| { &view.source[token.start..token.start + token.len] == "in_arg1" })
            .all(|token| token.var.is_none())
    );
    assert!(
        tree.variables.iter().any(|variable| {
            matches!(variable.anchor, Some(ast::VarAnchor::Register { .. }))
                && variable.ty.as_ref().and_then(|ty| ty.display.as_deref()) == Some("uint32_t")
                && view
                    .source
                    .contains(&format!("uint32_t {};", variable.name))
        }),
        "{}",
        view.source,
    );
    assert!(stripped.source.contains("(uint32_t arg1)"));
    let rendered = view
        .source
        .replacen(&format!(" {}(", tree.signature.name), " func_1000(", 1);
    let cases = [0, 7, i32::MAX as u32, i32::MIN as u32, u32::MAX].map(|bits| ([bits], bits));
    assert_win64_c_returns(&rendered, &cases);
}

#[test]
#[ignore = "requires the MSVC x64 C compiler and linker"]
fn matched_pdb_c_preview_checks_declared_narrow_return_lanes() {
    use aletheia_core::cli::report::{Request, analyze_path};
    use pdb::FallibleIterator;

    let scratch = new_scratch();
    let source = scratch.join("narrow_returns.c");
    fs::write(
        &source,
        r#"
static volatile unsigned long word_input = 0x9726ul;
__declspec(dllexport) unsigned char byte_result(void) { return 0xa5u; }
__declspec(dllexport) unsigned short word_result(void) { return (unsigned short)(word_input ^ 0x3217u); }
__declspec(dllexport) signed char signed_byte_result(void) { return -42; }
__declspec(dllexport) signed short signed_word_result(void) { return -17; }
__declspec(dllexport) unsigned long wide_result(void) { return 0x34567891ul; }
"#,
    )
    .unwrap();
    let dll = build_fixture(&msvc_x64_cl(), &source, &scratch, "/O2", true, &[], &[]);
    let pdb_path = dll.with_extension("pdb");
    let pdb = fs::read(&pdb_path).unwrap();
    // Keep the procedure records and change only the public records' locations.
    let mut symbols = pdb::PDB::open(std::io::Cursor::new(pdb.as_slice())).unwrap();
    let globals = symbols.global_symbols().unwrap();
    let mut publics = globals.iter();
    let [mut word, mut wide] = [None, None];
    while let Some(symbol) = publics.next().unwrap() {
        if symbol.raw_kind() == 0x110e
            && let pdb::SymbolData::Public(public) = symbol.parse().unwrap()
        {
            match public.name.as_bytes() {
                b"word_result" => word = Some(symbol.raw_bytes()),
                b"wide_result" => wide = Some(symbol.raw_bytes()),
                _ => {}
            }
        }
    }
    let find_address = |record: &[u8]| {
        let mut matches = pdb
            .windows(record.len())
            .enumerate()
            .filter(|(_, bytes)| *bytes == record);
        let (offset, _) = matches.next().unwrap();
        assert!(matches.next().is_none());
        offset + 6 // kind and flags, then the 32-bit offset and 16-bit section
    };
    let word = find_address(word.unwrap());
    let wide = find_address(wide.unwrap());
    let public_aliases = [false, true].map(|move_original| {
        let mut aliased = pdb.clone();
        aliased[wide..wide + 6].copy_from_slice(&pdb[word..word + 6]);
        if move_original {
            aliased[word..word + 6].copy_from_slice(&pdb[wide..wide + 6]);
        }
        let path = scratch.join(format!("alias-{move_original}.pdb"));
        fs::write(&path, aliased).unwrap();
        path
    });
    let raw = fs::read(&dll).unwrap();
    let image = AnalysisSnapshot::from_bytes(raw.clone());
    let exports = image
        .pe_metadata(cancellation::Cancellation::NEVER)
        .unwrap()
        .exports
        .unwrap();
    for (name, bytes, declared, rendered) in [
        (
            "byte_result",
            &[0xb0, 0xa5, 0xc3][..],
            Some(Width::W8),
            Some(Width::W8),
        ),
        (
            "byte_result",
            &[0xb4, 0xa5, 0xc3][..],
            Some(Width::W8),
            None,
        ),
        (
            "word_result",
            &[0xb0, 0x31, 0xb4, 0xa5, 0xc3][..],
            Some(Width::W16),
            Some(Width::W16),
        ),
        (
            "word_result",
            &[0xb0, 0x31, 0xc3][..],
            Some(Width::W16),
            None,
        ),
        (
            "word_result",
            &[0xb8, 0, 0xa5, 0, 0, 0xb0, 0x31, 0xc3][..], // mov eax, 0xa500; mov al, 0x31
            Some(Width::W16),
            Some(Width::W16),
        ),
        (
            "signed_byte_result",
            &[0xb0, 0xd6, 0xc3][..],
            Some(Width::W8),
            Some(Width::W8),
        ),
        (
            "signed_word_result",
            &[0x66, 0xb8, 0xef, 0xff, 0xc3][..],
            Some(Width::W16),
            Some(Width::W16),
        ),
        ("byte_result", &[0xc3][..], Some(Width::W8), None),
        ("wide_result", &[0xb0, 0x91, 0xc3][..], None, None),
    ] {
        let rva = exports
            .entries
            .iter()
            .find(|entry| entry.names.iter().any(|label| label.text == name))
            .unwrap()
            .target_rva;
        let types = image.debug_types(u64::from(rva), &pdb).unwrap();
        assert_eq!(types.narrow_integer_result, declared);
        let section = image
            .pe
            .sections
            .iter()
            .find(|section| section.contains_rva(rva))
            .unwrap();
        let offset = (section.raw_ptr + (rva - section.vaddr)) as usize;
        let size = types.procedure.byte_size as usize;
        assert!(size >= bytes.len());
        let mut patched = raw.clone();
        patched[offset..offset + size].fill(0x90);
        let (&ret, effects) = bytes.split_last().unwrap();
        patched[offset..offset + effects.len()].copy_from_slice(effects);
        patched[offset + size - 1] = ret;
        let case = scratch.join(format!("{name}-{:02x}-{}.dll", bytes[0], bytes.len()));
        fs::write(&case, patched).unwrap();
        let request = Request {
            address: u64::from(rva),
            count: 128,
            c_preview: true,
            ..Default::default()
        };
        let stripped = analyze_path(&case, &request);
        let stripped = stripped.decompiled.unwrap();
        if bytes.len() == 1 {
            assert_eq!(stripped.dialect, Some(Dialect::C));
            assert!(stripped.ast.unwrap().signature.result.is_none());
        } else if bytes.starts_with(&[0xb8, 0, 0xa5, 0, 0]) {
            // The preceding EAX write proves the lanes AL preserves. A
            // matched PDB can give this same function a narrower signature.
            assert_eq!(stripped.dialect, Some(Dialect::C), "{}", stripped.source);
            assert_eq!(
                stripped.ast.unwrap().signature.integer_result,
                Some(Width::W32)
            );
        } else {
            assert_eq!(stripped.dialect, Some(Dialect::Evidence));
        }
        let matched = analyze_path(
            &case,
            &Request {
                pdb: Some(pdb_path.clone()),
                validate: rendered.map(|_| 64),
                ..request
            },
        );
        assert!(matched.errors.is_empty(), "{:?}", matched.errors);
        let view = matched.decompiled.unwrap();
        if let Some(width) = rendered {
            assert_eq!(view.dialect, Some(Dialect::C), "{}", view.source);
            assert_eq!(view.ast.unwrap().signature.integer_result, Some(width));
            assert_eq!(matched.validation.unwrap().matched_inputs, 64);
        } else {
            assert_eq!(view.dialect, Some(Dialect::Evidence), "{}", view.source);
        }
        if name == "word_result" && bytes.len() == 5 {
            for path in &public_aliases {
                let ambiguous = analyze_path(
                    &case,
                    &Request {
                        address: u64::from(rva),
                        count: 128,
                        c_preview: true,
                        pdb: Some(path.clone()),
                        ..Default::default()
                    },
                );
                assert!(ambiguous.errors.is_empty(), "{:?}", ambiguous.errors);
                assert_eq!(ambiguous.debug_types.unwrap().narrow_integer_result, None);
                assert_eq!(
                    ambiguous.decompiled.unwrap().dialect,
                    Some(Dialect::Evidence)
                );
            }
        }
    }
}

#[test]
#[ignore = "requires the MSVC x64 C compiler and linker"]
fn matching_pdb_imports_declared_layouts_and_rejects_mismatches() {
    use aletheia_core::debug_types::Error;
    let compiler = msvc_x64_cl();
    let sources = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let scratch = new_scratch();
    let dll = build_fixture(
        &compiler,
        &sources.join("ir_record.c"),
        &scratch,
        "/O2",
        true,
        &[],
        &[],
    );
    let other = build_fixture(
        &compiler,
        &sources.join("ir_indexed.c"),
        &scratch,
        "/O2",
        true,
        &[],
        &[],
    );
    let raw = fs::read(&dll).unwrap();
    let image = AnalysisSnapshot::from_bytes(raw.clone());
    let indexed_image = AnalysisSnapshot::from_bytes(fs::read(&other).unwrap());
    let pdb = fs::read(dll.with_extension("pdb")).unwrap();
    let identity = image.codeview_identity().unwrap().unwrap();
    assert_eq!(identity.name, "ir_record.pdb");
    let mut report = image.debug_types(0x1000, &pdb).unwrap();
    assert_eq!(report.identity, identity);
    assert_eq!(report.procedure.name, "update_record");
    let analysis = image.analyze_ir(0x1000, 300).unwrap();
    let indexed = indexed_image.lift_ir(0x1000, 300).unwrap();
    for (image, ir) in [(&image, &analysis.ir), (&indexed_image, &indexed)] {
        let ast = leaf_ast(image, ir);
        for seed in 0..64_u32 {
            let value = seed.wrapping_mul(0x9e37_79b9);
            let input = (0..48_u32)
                .map(|offset| value.rotate_left(offset) as u8)
                .collect::<Vec<_>>();
            compare_leaf(&ast, ir, 120, || {
                let mut machine = Machine::default();
                machine
                    .map_memory(0x8000, 0x30_0000u64.to_le_bytes().to_vec(), false)
                    .unwrap();
                machine.map_memory(0x9000, input.clone(), true).unwrap();
                machine.set_register(Gpr::Rsp, 0x8000);
                machine.set_register(Gpr::Rcx, 0x9000);
                machine.set_register(Gpr::Rdx, u64::from(seed % 20));
                machine.set_register(Gpr::R8, u64::from(value));
                machine
            })
            .unwrap();
        }
        println!(
            "{}: 64 AST and IR comparisons with PDB build flags",
            ast.name
        );
    }
    report.corroborate(&analysis.frame);
    let [record] = report.arguments.as_slice() else {
        panic!("expected a struct parameter")
    };
    assert_eq!((record.position, record.by_pointer), (1, true));
    assert!(record.layout.complete);
    assert_eq!(
        (record.layout.name.as_str(), record.layout.byte_size),
        ("record", 24)
    );
    let fields: Vec<_> = record
        .layout
        .fields
        .iter()
        .map(|field| {
            (
                field.name.as_str(),
                field.offset,
                field.byte_size.unwrap(),
                field.observed_accesses.len(),
            )
        })
        .collect();
    assert_eq!(
        fields,
        [
            ("flags", 0, 2, 1),
            ("reserved", 2, 6, 0),
            ("payload", 8, 8, 1),
            ("count", 16, 4, 2),
            ("tail", 20, 4, 0)
        ]
    );
    let different_pdb = fs::read(other.with_extension("pdb")).unwrap();
    let mut overlapping = report;
    let mut other_view = overlapping.arguments[0].layout.fields[0].clone();
    other_view.offset = 1;
    other_view.byte_size = Some(1);
    overlapping.arguments[0].layout.fields.push(other_view);
    overlapping.corroborate(&analysis.frame);
    assert!(
        overlapping.arguments[0].layout.fields[0]
            .observed_accesses
            .is_empty()
    );
    assert!(matches!(
        image.debug_types(0x1000, &different_pdb),
        Err(Error::IdentityMismatch)
    ));
    assert!(matches!(
        image.debug_types(0x1001, &pdb),
        Err(Error::ProcedureMissing(0x1001))
    ));
    assert!(matches!(
        image.debug_types(0x1000, &pdb[..pdb.len() - 1]),
        Err(Error::Container)
    ));
    let mut different_age = raw;
    let age = identity.file_offset + 20;
    different_age[age..age + 4].copy_from_slice(&(identity.age + 1).to_le_bytes());
    let different_age = AnalysisSnapshot::from_bytes(different_age);
    assert!(matches!(
        different_age.debug_types(0x1000, &pdb),
        Err(Error::IdentityMismatch)
    ));
}

#[test]
#[ignore = "requires the MSVC x64 C compiler and linker"]
fn matching_pdb_corroborates_fixed_and_indexed_array_members() {
    use aletheia_core::cancellation::Cancellation;
    use aletheia_core::ir::frame::RegionEvidence;

    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ir_pdb_arrays.c");
    let dll = build_fixture(
        &msvc_x64_cl(),
        &source,
        &new_scratch(),
        "/O2",
        true,
        &[],
        &[],
    );
    let pdb = fs::read(dll.with_extension("pdb")).unwrap();
    let image = AnalysisSnapshot::from_bytes(fs::read(dll).unwrap());
    let exports = image
        .pe_metadata(Cancellation::NEVER)
        .unwrap()
        .exports
        .unwrap();
    for (name, fixed, indexed) in [
        ("read_array_member", true, true),
        ("read_indexed_only", false, true),
        ("read_array_byte", false, false),
    ] {
        let rva = u64::from(
            exports
                .entries
                .iter()
                .find(|entry| entry.names.iter().any(|export| export.text == name))
                .unwrap()
                .target_rva,
        );
        let analysis = image.analyze_ir(rva, 150).unwrap();
        let frame = analysis.frame;
        let mut report = image.debug_types(rva, &pdb).unwrap();
        report.corroborate(&frame);
        let [argument] = report.arguments.as_slice() else {
            panic!("{report:?}")
        };
        compare_pdb_reader(
            &image,
            &analysis.ir,
            name,
            argument.layout.byte_size,
            64,
            None,
        );
        assert!(argument.layout.complete);
        assert_eq!(argument.abi_position, Some(1));
        let array_position = argument
            .layout
            .fields
            .iter()
            .position(|field| field.name == "values")
            .unwrap();
        let values = &argument.layout.fields[array_position];
        let array = values.array.as_ref().unwrap();
        assert_eq!(
            (
                values.offset,
                values.byte_size,
                array.count,
                array.element_byte_size
            ),
            (4, Some(16), 4, 4)
        );
        let matrix = argument
            .layout
            .fields
            .iter()
            .find(|field| field.name == "matrix")
            .unwrap()
            .array
            .as_ref()
            .unwrap();
        assert_eq!((matrix.count, matrix.element_byte_size), (2, 12));
        assert_eq!(
            values.observed_accesses.len(),
            usize::from(fixed),
            "{name}: {values:?}"
        );
        if fixed {
            assert_eq!(values.observed_accesses[0].offset, 12);
            assert_eq!(values.observed_accesses[0].width, Width::W32);
        }
        assert_eq!(
            array.indexed_accesses.len(),
            usize::from(indexed),
            "{name}: {frame:?}"
        );
        if indexed {
            assert_eq!(array.indexed_accesses[0].index.stride, 4);
            assert_eq!(array.indexed_accesses[0].access.offset, 4);
        }
        if name == "read_indexed_only" {
            assert!(frame.argument_layouts.is_empty());
        }
        if name == "read_array_byte" {
            assert!(
                frame.argument_layouts[0]
                    .regions
                    .iter()
                    .any(|region| region.offset == 5
                        && matches!(
                            region.evidence,
                            RegionEvidence::Field {
                                width: Width::W8,
                                ..
                            }
                        ))
            );
        }
        if fixed && indexed {
            let fields = &mut report.arguments[0].layout.fields;
            let mut overlapping = fields[array_position].clone();
            overlapping.offset = 8;
            overlapping.byte_size = Some(4);
            overlapping.array = None;
            fields.push(overlapping);
            report.corroborate(&frame);
            let values = &report.arguments[0].layout.fields[array_position];
            assert_eq!(values.observed_accesses.len(), 1);
            assert!(values.array.as_ref().unwrap().indexed_accesses.is_empty());
        }
        println!("{name} at RVA {rva:#x}: fixed element {fixed}, indexed element {indexed}");
    }
}

#[test]
#[ignore = "requires the MSVC x64 C compiler and linker"]
fn matching_pdb_links_bitfield_storage_without_assigning_member_accesses() {
    use aletheia_core::cancellation::Cancellation;

    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ir_pdb_bitfields.c");
    let dll = build_fixture(
        &msvc_x64_cl(),
        &source,
        &new_scratch(),
        "/O2",
        true,
        &[],
        &[],
    );
    let pdb = fs::read(dll.with_extension("pdb")).unwrap();
    let image = AnalysisSnapshot::from_bytes(fs::read(dll).unwrap());
    let exports = image
        .pe_metadata(Cancellation::NEVER)
        .unwrap()
        .exports
        .unwrap();
    for (name, expect_storage) in [("read_bitfields", true), ("read_bitfield_byte", false)] {
        let rva = u64::from(
            exports
                .entries
                .iter()
                .find(|entry| entry.names.iter().any(|export| export.text == name))
                .unwrap()
                .target_rva,
        );
        let analysis = image.analyze_ir(rva, 100).unwrap();
        let frame = analysis.frame;
        let mut report = image.debug_types(rva, &pdb).unwrap();
        report.corroborate(&frame);
        let [argument] = report.arguments.as_slice() else {
            panic!("{report:?}")
        };
        let layout = &argument.layout;
        compare_pdb_reader(&image, &analysis.ir, name, layout.byte_size, 1, None);
        assert!(layout.complete);
        assert_eq!(layout.byte_size, 8);
        let (fields, checksum) = layout.fields.split_at(3);
        let bits: Vec<_> = fields
            .iter()
            .map(|field| {
                let spec = field.bitfield.unwrap();
                assert_eq!(
                    (field.offset, field.byte_size, spec.storage_type_index),
                    (0, Some(4), 0x75)
                );
                assert!(field.observed_accesses.is_empty());
                (field.name.as_str(), spec.bit_offset, spec.bit_size)
            })
            .collect();
        assert_eq!(
            bits,
            [("category", 0, 7), ("length", 7, 13), ("level", 20, 12)]
        );
        assert_eq!(checksum[0].name, "checksum");
        assert_eq!(checksum[0].observed_accesses.len(), 1);
        assert_eq!(
            layout.bitfield_storage.len(),
            usize::from(expect_storage),
            "{name}: {frame:?}"
        );
        if expect_storage {
            let storage = &layout.bitfield_storage[0];
            assert_eq!((storage.offset, storage.byte_size), (0, 4));
            assert_eq!(storage.accesses.len(), 1);
            assert_eq!(storage.accesses[0].width, Width::W32);
            println!(
                "{name}: storage read at {:#x}",
                storage.accesses[0].source.va
            );
            report.arguments[0].layout.fields[1]
                .bitfield
                .as_mut()
                .unwrap()
                .bit_offset = 6;
            report.corroborate(&frame);
            assert!(report.arguments[0].layout.bitfield_storage.is_empty());
        }
    }
}

#[test]
#[ignore = "requires the MSVC x64 C++ compiler and linker"]
fn matching_pdb_recovers_fixed_base_classes_and_retains_derived_members() {
    use aletheia_core::{cancellation::Cancellation, ir::frame::RegionEvidence};

    let source =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ir_pdb_inheritance.cpp");
    let dll = build_fixture(
        &msvc_x64_cl(),
        &source,
        &new_scratch(),
        "/O2",
        true,
        &[],
        &[],
    );
    let pdb = fs::read(dll.with_extension("pdb")).unwrap();
    let image = AnalysisSnapshot::from_bytes(fs::read(dll).unwrap());
    let exports = image
        .pe_metadata(Cancellation::NEVER)
        .unwrap()
        .exports
        .unwrap();
    let analyze = |name: &str| {
        let rva = u64::from(
            exports
                .entries
                .iter()
                .find(|entry| entry.names.iter().any(|export| export.text == name))
                .unwrap()
                .target_rva,
        );
        let analysis = image.analyze_ir(rva, 100).unwrap();
        let frame = analysis.frame;
        let mut report = image.debug_types(rva, &pdb).unwrap();
        report.corroborate(&frame);
        compare_pdb_reader(
            &image,
            &analysis.ir,
            name,
            report.arguments[0].layout.byte_size,
            1,
            None,
        );
        (report, frame)
    };
    let (mut report, frame) = analyze("read_inheritance");
    let layout = &mut report.arguments[0].layout;
    assert!(layout.complete, "{layout:?}");
    assert_eq!(
        (layout.name.as_str(), layout.byte_size),
        ("derived_record", 16)
    );
    let bases: Vec<_> = layout
        .base_classes
        .iter()
        .map(|base| (base.name.as_str(), base.offset, base.object_byte_size))
        .collect();
    assert_eq!(
        bases,
        [("first_base", 0, Some(8)), ("second_base", 8, Some(4))]
    );
    let [own] = layout.fields.as_slice() else {
        panic!("{layout:?}");
    };
    assert_eq!(
        (own.name.as_str(), own.offset, own.byte_size),
        ("own", 12, Some(4))
    );
    assert_eq!(own.observed_accesses.len(), 1);
    let regions = &frame.argument_layouts[0].regions;
    let decoded: Vec<_> = regions
        .iter()
        .filter_map(|region| match &region.evidence {
            RegionEvidence::Field { accesses, .. } => Some((region.offset, region.size, accesses)),
            _ => None,
        })
        .collect();
    assert_eq!(decoded.len(), 3);
    assert_eq!((decoded[0].0, decoded[0].1), (0, 8));
    assert_eq!((decoded[1].0, decoded[1].1), (8, 4));
    assert_eq!(decoded[2], (12, 4, &own.observed_accesses));
    println!(
        "read_inheritance: own read at {:#x}",
        own.observed_accesses[0].source.va
    );

    layout.base_classes[1].object_byte_size = Some(8);
    report.corroborate(&frame);
    assert!(
        report.arguments[0].layout.fields[0]
            .observed_accesses
            .is_empty()
    );

    let (virtual_base, _) = analyze("read_virtual_derived");
    let layout = &virtual_base.arguments[0].layout;
    assert_eq!(layout.name, "virtual_record");
    assert!(!layout.complete);
    assert!(layout.base_classes.is_empty());
    let [own] = layout.fields.as_slice() else {
        panic!("{layout:?}");
    };
    assert_eq!(own.name, "own");
    assert!(own.observed_accesses.is_empty());
}

#[test]
#[ignore = "requires the MSVC x64 C++ compiler and linker"]
fn matching_pdb_preserves_enum_values_and_array_accesses() {
    use aletheia_core::{cancellation::Cancellation, debug_types::EnumeratorStatus};

    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ir_pdb_enums.cpp");
    let dll = build_fixture(
        &msvc_x64_cl(),
        &source,
        &new_scratch(),
        "/O2",
        true,
        &[],
        &[],
    );
    let pdb = fs::read(dll.with_extension("pdb")).unwrap();
    let image = AnalysisSnapshot::from_bytes(fs::read(dll).unwrap());
    let exports = image
        .pe_metadata(Cancellation::NEVER)
        .unwrap()
        .exports
        .unwrap();
    let analyze = |name: &str| {
        let rva = u64::from(
            exports
                .entries
                .iter()
                .find(|entry| entry.names.iter().any(|export| export.text == name))
                .unwrap()
                .target_rva,
        );
        let analysis = image.analyze_ir(rva, 100).unwrap();
        let mut report = image.debug_types(rva, &pdb).unwrap();
        report.corroborate(&analysis.frame);
        compare_pdb_reader(
            &image,
            &analysis.ir,
            name,
            report.arguments[0].layout.byte_size,
            2,
            None,
        );
        report
    };
    let report = analyze("read_enum_record");
    assert!(report.omitted_enumerations.is_none());
    assert_eq!(report.enumerations.len(), 2);
    let enumeration = |name| {
        let item = report
            .enumerations
            .iter()
            .find(|item| item.name == name)
            .unwrap();
        assert_eq!(item.status, EnumeratorStatus::Complete, "{item:?}");
        assert_eq!(item.byte_size, 8);
        assert_eq!(usize::from(item.declared_count), item.enumerators.len());
        item
    };
    let states = enumeration("signed_state");
    let flags = enumeration("wide_flags");
    assert!(states.signed);
    assert!(!flags.signed);
    let state_values = [
        ("minimum", "-9223372036854775808"),
        ("idle", "-3"),
        ("active", "12"),
    ];
    let flag_values = [
        ("none", "0"),
        ("edge", "9007199254740993"),
        ("all", "18446744073709551615"),
        ("all_alias", "18446744073709551615"),
    ];
    for (enumeration, expected) in [
        (states, state_values.as_slice()),
        (flags, flag_values.as_slice()),
    ] {
        let values: Vec<_> = enumeration
            .enumerators
            .iter()
            .map(|item| (item.name.as_str(), item.value.as_str()))
            .collect();
        assert_eq!(values, expected);
    }

    let [argument] = report.arguments.as_slice() else {
        panic!("{report:?}");
    };
    assert!(argument.layout.complete);
    let [state, flag, history] = argument.layout.fields.as_slice() else {
        panic!("{argument:?}");
    };
    assert_eq!(
        (state.offset, state.enum_type_index),
        (0, Some(states.type_index))
    );
    assert_eq!(
        (flag.offset, flag.enum_type_index),
        (8, Some(flags.type_index))
    );
    assert_eq!(
        (history.offset, history.enum_type_index),
        (16, Some(flags.type_index))
    );
    assert_eq!(state.observed_accesses.len(), 1);
    assert_eq!(flag.observed_accesses.len(), 1);
    let array = history.array.as_ref().unwrap();
    assert_eq!((array.element_byte_size, array.count), (8, 2));
    assert_eq!(array.indexed_accesses.len(), 1);
    println!(
        "read_enum_record: indexed read at {:#x}",
        array.indexed_accesses[0].access.source.va
    );
    let returns_enum = analyze("read_enum_state");
    assert_eq!(returns_enum.arguments[0].abi_position, Some(1));
    assert_eq!(
        returns_enum.arguments[0].layout.fields[0]
            .observed_accesses
            .len(),
        1
    );
}

#[test]
#[ignore = "requires the MSVC x64 C++ compiler and linker"]
fn matching_pdb_links_embedded_fields_without_assigning_union_alternatives() {
    use aletheia_core::cancellation::Cancellation;

    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ir_pdb_embedded.cpp");
    let dll = build_fixture(
        &msvc_x64_cl(),
        &source,
        &new_scratch(),
        "/O2",
        true,
        &[],
        &[],
    );
    let pdb = fs::read(dll.with_extension("pdb")).unwrap();
    let image = AnalysisSnapshot::from_bytes(fs::read(dll).unwrap());
    let exports = image
        .pe_metadata(Cancellation::NEVER)
        .unwrap()
        .exports
        .unwrap();
    let rva = u64::from(exports.entries[0].target_rva);
    let analysis = image.analyze_ir(rva, 100).unwrap();
    let frame = analysis.frame;
    let mut report = image.debug_types(rva, &pdb).unwrap();
    report.corroborate(&frame);
    assert_eq!(report.enumerations.len(), 1);
    let state_type = report.enumerations[0].type_index;
    assert_eq!(report.enumerations[0].name, "nested_state");
    let layout = &report.arguments[0].layout;
    compare_pdb_reader(
        &image,
        &analysis.ir,
        "read_embedded",
        layout.byte_size,
        1,
        None,
    );
    assert!(layout.complete);
    let [signature, body, trailer, choice, pointer] = layout.fields.as_slice() else {
        panic!("{layout:?}");
    };
    assert_eq!(signature.observed_accesses.len(), 1);
    assert_eq!(
        (body.offset, trailer.offset, choice.offset, pointer.offset),
        (4, 20, 40, 48)
    );
    assert!(pointer.embedded.is_none() && pointer.embedded_stop.is_none());
    let body = body.embedded.as_ref().unwrap();
    let trailer = trailer.embedded.as_ref().unwrap();
    assert_eq!(body.type_index, trailer.type_index);
    assert_eq!(body.name, "middle_record");
    assert_eq!(body.fields[1].offset, 4);
    let body_values = body.fields[1].embedded.as_ref().unwrap();
    let trailer_values = trailer.fields[1].embedded.as_ref().unwrap();
    assert_eq!(body_values.name, "leaf_record");
    assert_eq!(body_values.fields[2].enum_type_index, Some(state_type));
    for (fields, offsets) in [
        (&body_values.fields, [None, Some(10), Some(12)]),
        (&trailer_values.fields, [Some(24), None, None]),
    ] {
        for (field, offset) in fields.iter().zip(offsets) {
            assert_eq!(
                field.observed_accesses.len(),
                usize::from(offset.is_some()),
                "{field:?}"
            );
            if let Some(offset) = offset {
                assert_eq!(field.observed_accesses[0].offset, offset);
            }
        }
    }
    let choice = choice.embedded.as_ref().unwrap();
    assert_eq!(choice.kind, "union");
    assert!(
        choice
            .fields
            .iter()
            .all(|field| field.observed_accesses.is_empty())
    );

    // A sibling overlapping the same root range makes the nested attribution ambiguous.
    report.arguments[0].layout.fields[2].offset = 4;
    report.corroborate(&frame);
    let children = &report.arguments[0].layout.fields[1]
        .embedded
        .as_ref()
        .unwrap()
        .fields;
    let leaf = children[1].embedded.as_ref().unwrap();
    assert!(
        leaf.fields
            .iter()
            .all(|field| field.observed_accesses.is_empty())
    );
}

#[test]
#[ignore = "requires the MSVC x64 C++ compiler and linker"]
fn matching_pdb_links_nested_arrays_only_across_unambiguous_spans() {
    use aletheia_core::{
        cancellation::Cancellation,
        debug_types::{ArrayLayout, Layout},
    };

    fn page_array(layout: &Layout, field: usize) -> &ArrayLayout {
        let page = layout.fields[field].embedded.as_ref().unwrap();
        let group = page.fields[1].embedded.as_ref().unwrap();
        group.fields[1].array.as_ref().unwrap()
    }

    let source =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ir_pdb_nested_arrays.cpp");
    let dll = build_fixture(
        &msvc_x64_cl(),
        &source,
        &new_scratch(),
        "/O2",
        true,
        &[],
        &[],
    );
    let pdb = fs::read(dll.with_extension("pdb")).unwrap();
    let image = AnalysisSnapshot::from_bytes(fs::read(dll).unwrap());
    let exports = image
        .pe_metadata(Cancellation::NEVER)
        .unwrap()
        .exports
        .unwrap();
    let analyze = |name: &str, index_count| {
        let rva = u64::from(
            exports
                .entries
                .iter()
                .find(|entry| entry.names.iter().any(|export| export.text == name))
                .unwrap()
                .target_rva,
        );
        let analysis = image.analyze_ir(rva, 100).unwrap();
        let frame = analysis.frame;
        let mut report = image.debug_types(rva, &pdb).unwrap();
        report.corroborate(&frame);
        let layout = &report.arguments[0].layout;
        let pointee = (name == "read_pointed_values").then(|| {
            let pointer = layout
                .fields
                .iter()
                .find(|field| field.name == "pointed")
                .unwrap();
            let page = layout.fields[1].embedded.as_ref().unwrap();
            let group = page.fields[1].embedded.as_ref().unwrap();
            (pointer.offset, group.byte_size)
        });
        compare_pdb_reader(
            &image,
            &analysis.ir,
            name,
            layout.byte_size,
            index_count,
            pointee,
        );
        (report, frame)
    };

    let (mut report, frame) = analyze("read_nested_values", 4);
    let layout = &report.arguments[0].layout;
    assert!(layout.complete);
    assert_eq!(
        (
            layout.fields[1].offset,
            layout.fields[2].offset,
            layout.fields[3].offset
        ),
        (4, 32, 60)
    );
    for (member, offset) in [(1, 12), (2, 40)] {
        let array = page_array(layout, member);
        assert_eq!((array.count, array.element_byte_size), (4, 4));
        let [access] = array.indexed_accesses.as_slice() else {
            panic!("{array:?}");
        };
        assert_eq!((access.access.offset, access.index.stride), (offset, 4));
    }
    assert!(
        frame
            .indexed_arguments
            .iter()
            .any(|indexed| indexed.offset == 64)
    );
    let union = layout.fields[3].embedded.as_ref().unwrap();
    let alternate = union.fields[0].embedded.as_ref().unwrap();
    assert!(
        alternate.fields[1]
            .array
            .as_ref()
            .unwrap()
            .indexed_accesses
            .is_empty()
    );

    // The array start is still unique when a sibling overlaps a later element.
    report.arguments[0].layout.fields[2].offset = 20;
    report.corroborate(&frame);
    assert!(
        page_array(&report.arguments[0].layout, 1)
            .indexed_accesses
            .is_empty()
    );

    for (name, width, stride, element, follows_pointer, index_count) in [
        ("read_nested_byte", Width::W8, 4, None, false, 4),
        (
            "read_nested_byte_stride",
            Width::W8,
            1,
            Some(Width::W8),
            false,
            16,
        ),
        ("read_nested_stride", Width::W32, 8, None, false, 2),
        (
            "read_pointed_values",
            Width::W32,
            4,
            Some(Width::W32),
            true,
            4,
        ),
    ] {
        let (report, frame) = analyze(name, index_count);
        assert!(
            frame.indexed_arguments.iter().any(|indexed| {
                let has_pointer_path = !indexed.pointer_path.is_empty();
                indexed.element_width == element
                    && indexed.stride == stride
                    && has_pointer_path == follows_pointer
                    && indexed
                        .accesses
                        .iter()
                        .any(|access| access.access.width == width)
            }),
            "{name}: {:?}",
            frame.indexed_arguments
        );
        let layout = &report.arguments[0].layout;
        assert!(page_array(layout, 1).indexed_accesses.is_empty(), "{name}");
        assert!(page_array(layout, 2).indexed_accesses.is_empty(), "{name}");
    }
}

fn assert_seeded_ast_validation(snapshot: &AnalysisSnapshot, entry: u64, label: &str) {
    use aletheia_core::cancellation::Cancellation;

    let ir = snapshot.lift_ir(entry, 350).unwrap();
    let evidence = snapshot
        .decompile_with_renderer(
            entry,
            350,
            Default::default(),
            Renderer::Ast,
            Cancellation::NEVER,
        )
        .unwrap();
    let report =
        eval::validate(evidence.ast.as_ref().unwrap(), &ir, 64, Cancellation::NEVER).unwrap();
    assert_ast_validation(&report, label, &evidence);
}

fn assert_ast_validation(report: &eval::Report, label: &str, evidence: &DecompiledFunction) {
    assert_eq!(
        report.outcome,
        eval::Outcome::Matched,
        "{label}: {report:?}\n{}",
        evidence.source
    );
    assert_eq!(report.matched_inputs, 64);
    println!(
        "{label}: {} AST and IR model comparisons",
        report.matched_inputs
    );
}

fn assert_exception_call_validation(
    snapshot: &AnalysisSnapshot,
    ir: &Function,
    label: &str,
    tested_import: Option<&str>,
) {
    use aletheia_core::cancellation::Cancellation;
    use aletheia_core::ir::Target;
    use aletheia_core::ir::deobf::{Input, InputOrigin, MemoryInput, RegisterInput};

    const COUNTER: u64 = eval::ARGUMENT_AREA + 56;
    const SYNTHETIC_IMPORT: u64 = 0x2000_1000;
    const CHANGED_TARGET: u64 = 0x2000_2000;
    let view = snapshot
        .decompile_with_renderer(
            ir.entry_va,
            240,
            Default::default(),
            Renderer::Ast,
            Cancellation::NEVER,
        )
        .unwrap();
    let (call_va, pages) = if let Some(symbol) = tested_import {
        let call = view
            .import_calls
            .iter()
            .find(|call| call.symbol == symbol)
            .unwrap_or_else(|| panic!("{label}: missing {symbol} import"));
        (
            call.source.va,
            vec![MemoryInput {
                va: call.slot_va,
                bytes: SYNTHETIC_IMPORT.to_le_bytes().to_vec(),
            }],
        )
    } else {
        let call = ir
            .instructions
            .iter()
            .find(|row| {
                matches!(
                    row.operation,
                    Operation::Call {
                        target: Target::Direct { .. },
                        ..
                    }
                )
            })
            .unwrap_or_else(|| panic!("{label}: missing a direct call"));
        (call.source.va, Vec::new())
    };
    let inputs = || {
        (0..64_u32)
            .map(|index| {
                let mode = match index % 3 {
                    0 => 1,
                    1 => 0,
                    _ => {
                        if tested_import.is_some() {
                            1
                        } else {
                            2
                        }
                    }
                };
                let initial = index.wrapping_mul(0x9e37_79b9);
                Input {
                    index,
                    origin: InputOrigin::Supplied,
                    registers: vec![
                        RegisterInput {
                            register: Gpr::Rcx,
                            value: mode,
                        },
                        RegisterInput {
                            register: Gpr::Rdx,
                            value: COUNTER,
                        },
                    ],
                    xmm: Vec::new(),
                    memory: vec![MemoryInput {
                        va: COUNTER,
                        bytes: initial.to_le_bytes().to_vec(),
                    }],
                }
            })
            .collect()
    };
    let validate = |ast: &ast::FunctionAst| {
        eval::validate_inputs(ast, ir, inputs(), pages.clone(), Cancellation::NEVER)
            .unwrap_or_else(|error| panic!("{label}: {error}"))
    };
    let ast = view.ast.as_ref().unwrap();
    let report = validate(ast);
    assert_ast_validation(&report, label, &view);

    let mut changed = ast.clone();
    let target = changed
        .exprs
        .iter_mut()
        .find_map(|expr| match &mut expr.kind {
            ast::ExprKind::Intrinsic {
                native: Some(ast::NativeIntrinsic::Call { source, target, .. }),
                ..
            } if source.va == call_va => Some(target),
            _ => None,
        })
        .unwrap_or_else(|| panic!("{label}: missing AST call at {call_va:#x}"));
    *target = Target::Direct { va: CHANGED_TARGET };
    let report = validate(&changed);
    assert!(
        matches!(
            report.outcome,
            eval::Outcome::Diverged {
                input: 0,
                difference: eval::Difference {
                    observable: eval::Observable::Call,
                    event: Some(0),
                    ..
                },
            }
        ),
        "{label}: {report:?}"
    );
    println!("{label}: detected changed target at the first modeled call");
}

#[test]
#[ignore = "requires the MSVC x64 assembler and linker"]
fn win64_local_calls_keep_only_unobserved_unwind_anchors() {
    use cancellation::Cancellation;

    let cases = [
        ("call_dead_anchor", true, true),
        ("call_live_anchor", true, false),
        ("call_conflicting_anchor", false, false),
    ];
    let scratch = new_scratch();
    let exports = cases.map(|(name, _, _)| name);
    let fixture = build_masm_fixture("ir_frame_anchors", &exports, &scratch);
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
    for (name, unwind_matches, proved) in cases {
        let caller = ast_lifts::export_rva(&snapshot, name);
        let frame = snapshot.analyze_ir(caller, 100).unwrap().frame;
        let [site] = frame.call_sites.as_slice() else {
            panic!("{name}: expected one direct call");
        };
        let callee = snapshot.analyze_ir(site.target_va, 100).unwrap().frame;
        assert_eq!(
            matches!(callee.unwind, UnwindReport::Matched { .. }),
            unwind_matches,
            "{name}: {:?}",
            callee.unwind
        );
        assert_eq!(site.projected_result, proved.then_some(Width::W8), "{name}");
        assert_eq!(site.closed_integer_summary, proved, "{name}");
        let view = snapshot
            .decompile_c_preview(caller, 100, Default::default(), Cancellation::NEVER)
            .unwrap();
        let dialect = if proved {
            Dialect::C
        } else {
            Dialect::Evidence
        };
        assert_eq!(view.decompiled.dialect, Some(dialect), "{name}");
    }
}

#[test]
#[ignore = "requires the MSVC x64 C compiler and Windows Python"]
fn win64_direct_call_inputs_match_msvc() {
    use aletheia_core::ir::calls::ValueOrigin;
    const STACK: u64 = 0x10_0000;
    const RSP: u64 = STACK + 0xc8;
    const OUTPUT: u64 = 0x20_0000;
    const SAVED_RETURN: u64 = 0x31_0000;
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ir_calls.c");
    let compiler = msvc_x64_cl();
    let scratch = new_scratch();
    let inputs: Vec<_> = [0_u32, 1, 0x8000_0000, u32::MAX]
        .into_iter()
        .flat_map(|initial| [0_u32, 1, 9, 42, 0x8000_0000, u32::MAX].map(|value| (initial, value)))
        .collect();
    for optimization in ["/Od", "/O2"] {
        let directory = scratch.join(&optimization[1..]);
        fs::create_dir(&directory).unwrap();
        let fixture = build(&compiler, &source, &directory, optimization);
        let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
        let (caller, analysis) = snapshot
            .function_catalog
            .candidates
            .iter()
            .filter(|candidate| candidate.sources.contains(&FunctionSource::Export))
            .find_map(|candidate| {
                let analysis = snapshot.analyze_ir(u64::from(candidate.rva), 350).unwrap();
                (!analysis.frame.call_sites.is_empty()).then_some((candidate.rva, analysis))
            })
            .expect("caller export and its direct call");
        let [site] = analysis.frame.call_sites.as_slice() else {
            panic!("{optimization}: one call site")
        };
        assert_eq!(
            site.arguments
                .iter()
                .map(|argument| argument.position)
                .collect::<Vec<_>>(),
            [1, 2, 3]
        );
        assert_eq!(site.arguments[0].minimum_object_size, Some(12));
        assert_eq!(
            site.arguments[0].value == ValueOrigin::Forwarded,
            optimization == "/O2"
        );
        let ValueOrigin::Constant { bits, definition } = site.arguments[1].value else {
            panic!("{optimization}: salt must have an exact reaching definition")
        };
        assert_eq!(bits, 42);
        assert!(definition.va < site.source.va);
        let result = site.observed_result.as_ref().expect("callee writes EAX");
        assert_eq!(result.width, Width::W32);
        assert!(!result.writes.is_empty());
        assert!(!result.returns.is_empty());
        assert!(
            result
                .writes
                .iter()
                .all(|source| source.va >= site.target_va)
        );
        let rendered = snapshot.decompile(u64::from(caller), 350).unwrap();
        let loc = rendered
            .source_locations
            .iter()
            .find(|location| location.address == site.source.va)
            .unwrap();
        let line = rendered.source.lines().nth(loc.line - 1).unwrap();
        assert!(
            line.contains("callee reads arg1 rcx, arg2 edx=0x2a, arg3 r8d"),
            "{line}"
        );
        assert!(
            line.contains("observed 32-bit accumulator result"),
            "{line}"
        );
        assert_seeded_ast_validation(&snapshot, u64::from(caller), optimization);
        let callee = snapshot.lift_ir(site.target_va, 350).unwrap();
        let ast = leaf_ast(&snapshot, &callee);
        let python = env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into());
        let observed = checked_output(
            Command::new(python)
                .args(["-I", "-c", CALL_REFERENCE])
                .arg(&fixture)
                .arg(serde_json::to_string(&inputs).unwrap()),
        );
        let native: Vec<(u32, [u32; 3])> = serde_json::from_slice(&observed.stdout).unwrap();
        assert_eq!(native.len(), inputs.len());
        for ((initial, value), (return_value, expected)) in inputs.iter().copied().zip(native) {
            let mut stack = vec![0; 0x110];
            stack[0xc8..0xd0].copy_from_slice(&SAVED_RETURN.to_le_bytes());
            let result = compare_leaf(&ast, &callee, 180, || {
                let mut model = Machine::default();
                model.map_memory(STACK, stack.clone(), true).unwrap();
                model
                    .map_memory(OUTPUT, initial.to_le_bytes().repeat(3), true)
                    .unwrap();
                model.set_register(Gpr::Rsp, RSP);
                model.set_register(Gpr::Rcx, OUTPUT);
                model.set_register(Gpr::Rdx, bits);
                model.set_register(Gpr::R8, u64::from(value));
                model
            })
            .unwrap();
            assert_eq!(
                result.machine.register(Gpr::Rax) as u32 ^ 0x101,
                return_value
            );
            for (index, word) in expected.into_iter().enumerate() {
                assert_eq!(
                    result
                        .machine
                        .read_memory(OUTPUT + (index as u64) * 4, Width::W32)
                        .unwrap() as u32,
                    word
                );
            }
        }
        println!(
            "{optimization} local call: {} native comparisons using the observed callee inputs",
            inputs.len()
        );
    }
}

#[test]
#[ignore = "requires the MSVC x64 C compiler and Windows Python"]
fn win64_stack_call_arguments_match_msvc() {
    use aletheia_core::ir::calls::ValueOrigin;
    const REFERENCE: &str = r#"
import ctypes, json, sys
call = ctypes.WinDLL(sys.argv[1]).call_stack
call.argtypes = (ctypes.c_uint32,)
call.restype = ctypes.c_uint64
print(json.dumps([call(value) for value in json.loads(sys.argv[2])]))
"#;
    const STACK: u64 = 0x10_0000;
    const RSP: u64 = STACK + 0x88;
    const SAVED_RETURN: u64 = 0x31_0000;
    const SIXTH_ARGUMENT: u64 = 0x1234_5678_9abc_def0;
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ir_stack_calls.c");
    let compiler = msvc_x64_cl();
    let scratch = new_scratch();
    let inputs: Vec<_> = [0_u32, 1, 3, 41, 42, 0x8000_0000, 0xffff_fffe, u32::MAX]
        .into_iter()
        .chain((1..=64_u32).map(|seed| seed.wrapping_mul(0x9e37_79b9).rotate_left(13)))
        .collect();
    let request = serde_json::to_string(&inputs).unwrap();
    let python = env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into());
    let observe_trace = |dll: &Path| observe_call_trace(&python, dll, &request);
    for optimization in ["/Od", "/O2"] {
        let directory = scratch.join(&optimization[1..]);
        fs::create_dir(&directory).unwrap();
        let fixture = build(&compiler, &source, &directory, optimization);
        let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
        let (caller, analysis) = snapshot
            .function_catalog
            .candidates
            .iter()
            .filter(|candidate| candidate.sources.contains(&FunctionSource::Export))
            .find_map(|candidate| {
                let analysis = snapshot.analyze_ir(u64::from(candidate.rva), 350).unwrap();
                (!analysis.frame.call_sites.is_empty()).then_some((candidate.rva, analysis))
            })
            .expect("caller export and its direct call");
        let [site] = analysis.frame.call_sites.as_slice() else {
            panic!("{optimization}: one call site")
        };
        let [fifth, sixth] = site.stack_arguments.as_slice() else {
            panic!("{optimization}: two stack inputs");
        };
        let mut stack = vec![0; 0x110];
        stack[0x88..0x90].copy_from_slice(&SAVED_RETURN.to_le_bytes());
        for (argument, position, width, bits) in [
            (fifth, 5, Width::W32, 42u64),
            (sixth, 6, Width::W64, SIXTH_ARGUMENT),
        ] {
            assert_eq!((argument.position, argument.width), (position, width));
            assert_eq!(argument.callee_entry_offset, 8 * position as i64);
            assert_eq!(argument.caller_rsp_offset, argument.callee_entry_offset - 8);
            assert!(argument.caller_entry_offset.unwrap() < 0);
            assert!(
                argument
                    .callee_reads
                    .iter()
                    .all(|source| source.va >= site.target_va)
            );
            let ValueOrigin::Constant {
                bits: observed,
                definition,
            } = argument.value
            else {
                panic!("{optimization}: exact stack store: {argument:?}");
            };
            assert_eq!(observed, bits);
            assert!(definition.va < site.source.va);
            let start = 0x88 + argument.callee_entry_offset as usize;
            let len = (width.bits() / 8) as usize;
            stack[start..start + len].copy_from_slice(&observed.to_le_bytes()[..len]);
        }
        let rendered = snapshot.decompile(u64::from(caller), 350).unwrap();
        let location = rendered
            .source_locations
            .iter()
            .find(|loc| loc.address == site.source.va)
            .unwrap();
        let line = rendered.source.lines().nth(location.line - 1).unwrap();
        assert!(
            line.contains(
                "callee reads stack arg5 [rsp+0x20]=0x2a, arg6 [rsp+0x28]=0x123456789abcdef0"
            ),
            "{line}"
        );
        assert_seeded_ast_validation(&snapshot, u64::from(caller), optimization);
        let caller_c = render_native(&snapshot, u64::from(caller), 350, Renderer::C);
        assert_eq!(caller_c.dialect, Some(Dialect::C), "{}", caller_c.source);
        assert!(
            caller_c.source.lines().any(|line| {
                line.contains("aletheia_call_") && line.contains("0x123456789abcdef0ULL")
            }) && !caller_c.source.contains("local_10"),
            "{optimization}: {}",
            caller_c.source
        );
        let observed = checked_output(
            Command::new(&python)
                .args(["-I", "-c", REFERENCE])
                .arg(&fixture)
                .arg(&request),
        );
        let native: Vec<u64> = serde_json::from_slice(&observed.stdout).unwrap();
        assert_eq!(native.len(), inputs.len());
        let callee = snapshot.lift_ir(site.target_va, 350).unwrap();
        let preview = render_native(&snapshot, u64::from(site.target_rva), 350, Renderer::C);
        assert_eq!(
            preview.dialect,
            Some(Dialect::C),
            "{optimization}: {}",
            preview.source
        );
        assert!(
            preview.source.contains("uint32_t arg5")
                && preview.source.contains("uint64_t arg6")
                && preview.source.contains(" * (uint64_t)")
                && !preview.source.contains("load_u"),
            "{optimization}: {}",
            preview.source
        );
        let traced = build_traced_call_fixture(&compiler, &source, optimization);
        let native_trace = observe_trace(&traced);
        assert_eq!(native_trace.len(), inputs.len());
        for ((&input, &expected), (result, calls)) in inputs.iter().zip(&native).zip(&native_trace)
        {
            assert_eq!(
                *result, expected,
                "{optimization} traced native return for {input:#x}"
            );
            assert_eq!(
                calls,
                &[(1, vec![u64::from(input), 1, 2, 3, 42, SIXTH_ARGUMENT])],
                "{optimization} traced native call for {input:#x}"
            );
        }
        let caller_name = &caller_c.ast.as_ref().unwrap().signature.name;
        let callee_name = &preview.ast.as_ref().unwrap().signature.name;
        let hook = format!("aletheia_call_{:x}", site.target_rva);
        let projected = format!(
            "{}
{}
{CALL_TRACE_HEADER}

uint64_t {hook}(uint32_t a, uint32_t b, uint32_t c, uint32_t d, uint32_t e, uint64_t f) {{
    RECORD_CALL(1, a, b, c, d, e, f);
    return {callee_name}(a, b, c, d, e, f);
}}
DEFINE_TRACED_ENTRY({caller_name})
",
            preview.source, caller_c.source,
        );
        check_c_fixture_unit("call_stack", &projected, &native_trace, observe_trace);
        for (input, expected) in inputs.iter().copied().zip(native) {
            let result = compare_leaf(&preview, &callee, 180, || {
                let mut model = Machine::default();
                model.map_memory(STACK, stack.clone(), true).unwrap();
                model.set_register(Gpr::Rsp, RSP);
                model.set_register(Gpr::Rcx, u64::from(input));
                model.set_register(Gpr::Rdx, 1);
                model.set_register(Gpr::R8, 2);
                model.set_register(Gpr::R9, 3);
                model
            })
            .unwrap();
            assert_eq!(result.machine.register(Gpr::Rax) ^ 0x101, expected);
        }
        println!(
            "{optimization} stack arguments: {} native comparisons at caller RVA {caller:#x}",
            inputs.len()
        );
    }
}

#[test]
#[ignore = "requires the MSVC x64 C compiler and Windows Python"]
fn win64_multi_hop_calls_match_msvc() {
    use aletheia_core::ir::calls::ValueOrigin;
    const REFERENCE: &str = r#"
import ctypes, json, sys
call = ctypes.WinDLL(sys.argv[1]).chain_entry
call.argtypes = (ctypes.c_uint32,)
call.restype = ctypes.c_uint32
print(json.dumps([call(value) for value in json.loads(sys.argv[2])]))
"#;
    const STACK: u64 = 0x10_0000;
    const RSP: u64 = STACK + 0x88;
    const SAVED_RETURN: u64 = 0x31_0000;
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ir_call_chain.c");
    let compiler = msvc_x64_cl();
    let scratch = new_scratch();
    let values: Vec<_> = [0_u32, 1, 42, 0x7fff_ffff, 0x8000_0000, u32::MAX]
        .into_iter()
        .chain((1..=64_u32).map(|seed| seed.wrapping_mul(0x9e37_79b9).rotate_left(13)))
        .collect();
    let python = env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into());
    let request = serde_json::to_string(&values).unwrap();
    let observe_trace = |dll: &Path| observe_call_trace(&python, dll, &request);
    for optimization in ["/Od", "/O2"] {
        let directory = scratch.join(&optimization[1..]);
        fs::create_dir(&directory).unwrap();
        let fixture = build(&compiler, &source, &directory, optimization);
        let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
        let entry = snapshot
            .function_catalog
            .candidates
            .iter()
            .find(|candidate| candidate.sources.contains(&FunctionSource::Export))
            .unwrap()
            .rva;
        let frame = snapshot.analyze_ir(u64::from(entry), 350).unwrap().frame;
        let [first] = frame.call_sites.as_slice() else {
            panic!("{optimization}: one call from the entry");
        };
        let [middle] = frame.call_functions.as_slice() else {
            panic!("{optimization}: one middle function");
        };
        let [second] = middle.call_sites.as_slice() else {
            panic!("{optimization}: one call in the middle function");
        };
        assert_eq!(first.target_va, middle.entry_va);
        assert!(first.closed_integer_summary, "{optimization}: {first:#?}");
        assert!(!first.closed_integer_leaf);
        assert!(second.closed_integer_leaf, "{optimization}: {second:#?}");
        assert!(!second.closed_integer_summary);
        assert_eq!(first.arguments[0].position, 1);
        assert_eq!(first.observed_result.as_ref().unwrap().width, Width::W32);
        assert_eq!(second.observed_result.as_ref().unwrap().width, Width::W32);
        if optimization == "/O2" {
            assert!(
                first.arguments[0]
                    .callee_uses
                    .iter()
                    .any(|use_| use_.source == second.source)
            );
        }
        let [fifth] = second.stack_arguments.as_slice() else {
            panic!("{optimization}: fifth stack argument");
        };
        assert_eq!(fifth.position, 5);
        let ValueOrigin::Constant { bits, .. } = fifth.value else {
            panic!("{optimization}: stack constant");
        };
        assert_eq!(bits, 42);
        assert_seeded_ast_validation(&snapshot, u64::from(entry), optimization);
        assert_seeded_ast_validation(&snapshot, middle.entry_va, optimization);
        let observed = checked_output(
            Command::new(&python)
                .args(["-I", "-c", REFERENCE])
                .arg(&fixture)
                .arg(&request),
        );
        let native: Vec<u32> = serde_json::from_slice(&observed.stdout).unwrap();
        assert_eq!(native.len(), values.len());
        let traced = build_traced_call_fixture(&compiler, &source, optimization);
        let native_trace = observe_trace(&traced);
        assert_eq!(native_trace.len(), values.len());
        for ((&input, &expected), (result, calls)) in values.iter().zip(&native).zip(&native_trace)
        {
            assert_eq!(
                *result,
                u64::from(expected),
                "{optimization} traced native return for {input:#x}"
            );
            assert_eq!(
                calls,
                &[
                    (1, vec![u64::from(input)]),
                    (2, vec![u64::from(input), 1, 2, 3, 42])
                ],
                "{optimization} traced native calls for {input:#x}"
            );
        }
        let root = render_native(&snapshot, u64::from(entry), 350, Renderer::C);
        let nested = render_native(&snapshot, u64::from(middle.entry_rva), 350, Renderer::C);
        let leaf_c = render_native(&snapshot, second.target_va, 350, Renderer::C);
        for function in [&root, &nested, &leaf_c] {
            assert_eq!(
                function.dialect,
                Some(Dialect::C),
                "{optimization}\n{}",
                function.source
            );
        }
        let root_name = &root.ast.as_ref().unwrap().signature.name;
        let nested_name = &nested.ast.as_ref().unwrap().signature.name;
        let leaf_name = &leaf_c.ast.as_ref().unwrap().signature.name;
        let first_hook = format!("aletheia_call_{:x}", first.target_rva);
        let second_hook = format!("aletheia_call_{:x}", second.target_rva);
        let projected = format!(
            "{}
{}
{}
{CALL_TRACE_HEADER}

uint32_t {first_hook}(uint32_t value) {{
    RECORD_CALL(1, value);
    return {nested_name}(value);
}}
uint32_t {second_hook}(uint32_t a, uint32_t b, uint32_t c, uint32_t d, uint32_t e) {{
    RECORD_CALL(2, a, b, c, d, e);
    return {leaf_name}(a, b, c, d, e);
}}
DEFINE_TRACED_ENTRY({root_name})
",
            leaf_c.source, nested.source, root.source,
        );
        check_c_fixture_unit("chain_entry", &projected, &native_trace, observe_trace);
        let leaf = snapshot.lift_ir(second.target_va, 350).unwrap();
        assert!(
            leaf.instructions
                .iter()
                .any(|instruction| matches!(instruction.operation, Operation::Shift { .. }))
        );
        let ast = leaf_ast(&snapshot, &leaf);
        for (input, expected) in values.iter().copied().zip(native) {
            let mut stack = vec![0; 0x110];
            stack[0x88..0x90].copy_from_slice(&SAVED_RETURN.to_le_bytes());
            let start = 0x88 + fifth.callee_entry_offset as usize;
            stack[start..start + 4].copy_from_slice(&(bits as u32).to_le_bytes());
            let result = compare_leaf(&ast, &leaf, 180, || {
                let mut model = Machine::default();
                model.map_memory(STACK, stack.clone(), true).unwrap();
                model.set_register(Gpr::Rsp, RSP);
                model.set_register(Gpr::Rcx, u64::from(input));
                model.set_register(Gpr::Rdx, 1);
                model.set_register(Gpr::R8, 2);
                model.set_register(Gpr::R9, 3);
                model
            })
            .unwrap();
            assert_eq!(
                result.machine.register(Gpr::Rax) as u32 ^ 0x101 ^ 0x202,
                expected
            );
        }
        println!(
            "{optimization} multi-hop calls: {} native comparisons at RVA {entry:#x}",
            values.len()
        );
    }
}

#[test]
#[ignore = "requires the MSVC x64 assembler, linker, and Windows Python"]
fn win64_opaque_predicate_reduction_matches_masm() {
    use aletheia_core::cancellation::Cancellation;
    use aletheia_core::ir::simplify::{PredicateRule, opaque_predicates};

    const REFERENCE: &str = r#"
import ctypes, json, sys
fixture = ctypes.WinDLL(sys.argv[1])
results = []
values = json.loads(sys.argv[2])
for name in ('opaque_copy_zero', 'input_square_sign'):
    function = getattr(fixture, name)
    function.argtypes = (ctypes.c_uint32,)
    function.restype = ctypes.c_uint32
    results.append([function(value) for value in values])
print(json.dumps(results))
"#;
    let cl = msvc_x64_cl();
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ir_predicates.asm");
    let scratch = new_scratch();
    checked_output(
        Command::new(cl.with_file_name("ml64.exe"))
            .current_dir(&scratch)
            .args(["/nologo", "/c", "/Foir_predicates.obj"])
            .arg(&source),
    );
    checked_output(
        Command::new(cl.with_file_name("link.exe"))
            .current_dir(&scratch)
            .env_remove("LINK")
            .env_remove("_LINK_")
            .args([
                "/NOLOGO",
                "/DLL",
                "/NOENTRY",
                "/NODEFAULTLIB",
                "/MACHINE:X64",
                "/INCREMENTAL:NO",
                "/NOIMPLIB",
                "/OUT:ir_predicates.dll",
                "/EXPORT:opaque_copy_zero",
                "/EXPORT:input_square_sign",
                "ir_predicates.obj",
            ]),
    );
    let fixture = check_fixture_evidence(scratch.join("ir_predicates.dll"));
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
    let mut values = vec![0_u32, 1, 46_340, 46_341, 0x7fff_ffff, 0x8000_0000, u32::MAX];
    values.extend((0_u32..256).map(|value| value.wrapping_mul(0x9e37_79b9)));
    let observed = checked_output(
        Command::new(env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into()))
            .args(["-I", "-c", REFERENCE])
            .arg(&fixture)
            .arg(serde_json::to_string(&values).unwrap()),
    );
    let native: Vec<Vec<u32>> = serde_json::from_slice(&observed.stdout).unwrap();
    assert_eq!(native[0], values);
    assert_eq!((native[1][2], native[1][3]), (1, 0));
    let entries: Vec<_> = snapshot
        .function_catalog
        .candidates
        .iter()
        .filter(|candidate| candidate.sources.contains(&FunctionSource::Export))
        .collect();
    assert_eq!(entries.len(), 2);
    for (index, entry) in entries.iter().enumerate() {
        let address = u64::from(entry.rva);
        let ir = snapshot.lift_ir(address, 100).unwrap();
        let ast = leaf_ast(&snapshot, &ir);
        let reduced = opaque_predicates(&ir, Cancellation::NEVER).unwrap();
        if index == 0 {
            assert_eq!(reduced.report.changes.len(), 1);
            assert_eq!(
                reduced.report.changes[0].rule,
                PredicateRule::ConstantOperands
            );
            assert_eq!(reduced.report.changes[0].definitions.len(), 3);
            let original = snapshot.decompile(address, 100).unwrap();
            let simplified = snapshot
                .decompile_with_predicates(address, 100, true, Cancellation::NEVER)
                .unwrap();
            assert!(original.source.contains("0xdead"));
            assert!(!simplified.source.contains("0xdead"));
            assert_eq!(simplified.predicate_reduction.unwrap(), reduced.report);
        } else {
            assert!(reduced.simplified.is_none());
        }
        for (&input, &expected) in values.iter().zip(&native[index]) {
            let state = || {
                let mut machine = Machine::default();
                machine.set_register(Gpr::Rcx, u64::from(input));
                machine.set_register(Gpr::Rsp, 0x4000);
                machine
                    .map_memory(0x4000, 0x8000u64.to_le_bytes().to_vec(), false)
                    .unwrap();
                machine
            };
            let before = compare_leaf(&ast, &ir, 40, state).unwrap();
            assert_eq!(before.machine.register(Gpr::Rax), u64::from(expected));
            if let Some(code) = &reduced.simplified {
                let result = state().run(code, 40).unwrap();
                assert_eq!(
                    result.machine.register(Gpr::Rax),
                    u64::from(expected),
                    "input {input:#x} at RVA {address:#x}"
                );
            }
        }
        println!("{} native comparisons at RVA {address:#x}", values.len());
    }
}

#[test]
#[ignore = "requires the MSVC x64 assembler, linker, and Windows Python"]
fn win64_dispatcher_reduction_matches_masm() {
    use aletheia_core::cancellation::Cancellation;
    use aletheia_core::ir::simplify::{Options, dispatchers};

    const REFERENCE: &str = r#"
import ctypes, json, sys
fixture = ctypes.WinDLL(sys.argv[1])
values = json.loads(sys.argv[2])
results = []
for name in ('flattened_leaf', 'mixed_dispatcher', 'live_dispatch_flags'):
    function = getattr(fixture, name)
    function.argtypes = (ctypes.c_uint32,)
    function.restype = ctypes.c_uint32
    results.append([function(value) for value in values])
print(json.dumps(results))
"#;
    let fixture = build_masm_fixture(
        "ir_dispatchers",
        &["flattened_leaf", "mixed_dispatcher", "live_dispatch_flags"],
        &new_scratch(),
    );
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
    let mut values = vec![0_u32, 1, 2, 3, 0x7fff_ffff, 0x8000_0000, u32::MAX];
    values.extend((0_u32..256).map(|value| value.wrapping_mul(0x9e37_79b9)));
    let observed = checked_output(
        Command::new(env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into()))
            .args(["-I", "-c", REFERENCE])
            .arg(&fixture)
            .arg(serde_json::to_string(&values).unwrap()),
    );
    let native: Vec<Vec<u32>> = serde_json::from_slice(&observed.stdout).unwrap();
    assert_eq!(&native[1][..4], &[5, 13, 5, 8]);
    assert!(native[2].iter().all(|&value| value == 1));
    let entries: Vec<_> = snapshot
        .function_catalog
        .candidates
        .iter()
        .filter(|candidate| candidate.sources.contains(&FunctionSource::Export))
        .collect();
    assert_eq!(entries.len(), 3);
    for (index, entry) in entries.iter().enumerate() {
        let address = u64::from(entry.rva);
        let original = snapshot.lift_ir(address, 100).unwrap();
        let ast = leaf_ast(&snapshot, &original);
        let reduced = dispatchers(&original, Cancellation::NEVER).unwrap();
        assert_eq!(
            reduced.report.changes.len(),
            [3, 1, 0][index],
            "{:#?}",
            reduced.report
        );
        assert_eq!(reduced.report.pruned.len(), [4, 0, 0][index]);
        assert!(reduced.report.skipped.is_none());
        if index == 0 {
            let default = reduced
                .report
                .changes
                .iter()
                .find(|change| !change.matched_case)
                .unwrap();
            assert_eq!(default.state, "0x3");
            assert_eq!(default.bypassed.len(), 4);
            assert_eq!(default.flags_overwritten_at, Some(default.target));
        }
        let edits = Options {
            dispatchers: true,
            ..Default::default()
        };
        let view = snapshot
            .decompile_with_simplifications(address, 100, edits, Cancellation::NEVER)
            .unwrap();
        assert_eq!(view.dispatcher_reduction, Some(reduced.report));
        let before = snapshot.decompile(address, 100).unwrap();
        assert!(before.dispatcher_reduction.is_none());
        assert_eq!(view.source == before.source, index == 2);
        let rewritten = reduced.simplified.as_ref().unwrap_or(&original);
        for (&input, &expected) in values.iter().zip(&native[index]) {
            let state = || {
                let mut machine = Machine::default();
                machine.set_register(Gpr::Rcx, input.into());
                machine.set_register(Gpr::Rsp, 0x4000);
                machine
                    .map_memory(0x4000, 0x8000u64.to_le_bytes().to_vec(), false)
                    .unwrap();
                machine
            };
            let observed = |result: IrExecution| {
                let registers = [Gpr::Rax, Gpr::Rcx, Gpr::R8, Gpr::Rsp]
                    .map(|register| result.machine.register(register));
                (registers, result.machine.flags)
            };
            let before = observed(compare_leaf(&ast, &original, 64, state).unwrap());
            assert_eq!(before.0[0], u64::from(expected));
            assert_eq!(
                observed(state().run(rewritten, 64).unwrap()),
                before,
                "input {input:#x} at RVA {address:#x}"
            );
        }
        println!(
            "{} native comparisons and modeled register/flag checks at RVA {address:#x}",
            values.len()
        );
    }
}

#[test]
fn native_table_base_survives_only_verified_local_calls_on_a_back_edge() {
    use pe_builder::{CODE, DIR_EXCEPTION, Format, PeBuilder, RDATA};

    for (name, callee, proved) in [
        ("preserved", [0xb8, 5, 0, 0, 0, 0xc3], true),
        ("dword write", [0x45, 0x31, 0xed, 0x90, 0x90, 0xc3], false),
        ("byte write", [0x41, 0xb5, 0, 0x90, 0x90, 0xc3], false),
        (
            "unresolved transfer",
            [0xff, 0xe0, 0x90, 0x90, 0x90, 0xc3],
            false,
        ),
        ("outside range", [0xeb, 0xd6, 0x90, 0x90, 0x90, 0xc3], false),
    ] {
        let mut code = [0xcc; 0x66];
        code[..0x1a].copy_from_slice(&[
            0x41, 0x55, // push r13
            0x4c, 0x8d, 0x2d, 0x3f, 0, 0, 0, // lea r13,[table at +0x48]
            0x83, 0xf9, 1, 0x77, 0x2a, // cmp ecx,1; ja return at +0x38
            0x89, 0xc8, // mov eax,ecx
            0x49, 0x63, 0x44, 0x85, 0, // movsxd rax,[r13+rax*4]
            0x4c, 0x01, 0xe8, // add rax,r13
            0xff, 0xe0, // jmp rax
        ]);
        code[0x20..0x34].copy_from_slice(&[
            0x48, 0x83, 0xec, 0x20, // sub rsp,32
            0xe8, 0x37, 0, 0, 0, // call +0x60
            0x48, 0x83, 0xc4, 0x20, // add rsp,32
            0xb9, 1, 0, 0, 0, // mov ecx,1
            0xeb, 0xd5, // jmp guard at +0x09
        ]);
        code[0x38..0x40].copy_from_slice(&[0xb8, 17, 0, 0, 0, 0x41, 0x5d, 0xc3]);
        code[0x48..0x4c].copy_from_slice(&(-0x28_i32).to_le_bytes());
        code[0x4c..0x50].copy_from_slice(&(-0x10_i32).to_le_bytes());
        code[0x60..].copy_from_slice(&callee);

        let mut builder = PeBuilder::new(Format::Pe32Plus);
        let text = builder.section(".text", &code, CODE);
        let entry = builder.section_rva(text);
        let unwind = builder.section(".xdata", &[1, 0, 0, 0], RDATA);
        let record = [entry + 0x60, entry + 0x66, builder.section_rva(unwind)]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect::<Vec<_>>();
        let functions = builder.section(".pdata", &record, RDATA);
        builder
            .directory(DIR_EXCEPTION, functions, 0, 12)
            .entry(text, 0);
        let snapshot = AnalysisSnapshot::from_bytes(builder.build().bytes);
        let decoded = snapshot
            .disassemble_function(u64::from(entry), 200)
            .unwrap();
        let rendered = render_native(&snapshot, u64::from(entry), 200, Renderer::Ast);
        if proved {
            let [table] = decoded.jump_tables.as_slice() else {
                panic!("{name}: {:?}", decoded.warnings);
            };
            let va = snapshot.pe.image_base + u64::from(entry);
            assert_eq!(table.dispatch_va, va + 0x18);
            assert_eq!(
                table
                    .cases
                    .iter()
                    .map(|case| case.target_va)
                    .collect::<Vec<_>>(),
                [va + 0x20, va + 0x38],
            );
            assert_eq!(
                rendered.control_flow.unwrap().unresolved_transfers,
                0,
                "{name}"
            );
        } else {
            assert!(decoded.jump_tables.is_empty(), "{name}");
            assert_eq!(
                rendered.control_flow.unwrap().unresolved_transfers,
                1,
                "{name}"
            );
        }
    }
}

#[test]
#[ignore = "requires the MSVC x64 assembler, linker, and Windows Python"]
fn win64_table_dispatcher_reduction_matches_masm() {
    use aletheia_core::cancellation::Cancellation;
    use aletheia_core::ir::simplify::{Options, dispatchers};
    use aletheia_core::switches::Encoding;
    use std::collections::BTreeMap;

    const EXPORTS: &[&str] = &[
        "flattened_table",
        "mixed_remapped_table",
        "live_dispatch_register",
        "fixed_register_hop",
        "fixed_pointer_hop",
    ];
    const REFERENCE: &str = r#"
import ctypes, json, sys
fixture = ctypes.WinDLL(sys.argv[1])
values = json.loads(sys.argv[2])
results = []
for name in json.loads(sys.argv[3]):
    function = getattr(fixture, name)
    function.argtypes = (ctypes.c_uint32,)
    function.restype = ctypes.c_uint32
    results.append([function(value) for value in values])
print(json.dumps(results))
"#;
    let fixture = build_masm_fixture("ir_table_dispatchers", EXPORTS, &new_scratch());
    let raw = fs::read(&fixture).unwrap();
    let snapshot = AnalysisSnapshot::from_bytes(raw.clone());
    let mut values = vec![0_u32, 1, 2, 3, 0x7fff_ffff, 0x8000_0000, u32::MAX];
    values.extend((0_u32..256).map(|value| value.wrapping_mul(0x9e37_79b9)));
    let observed = checked_output(
        Command::new(env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into()))
            .args(["-I", "-c", REFERENCE])
            .arg(&fixture)
            .arg(serde_json::to_string(&values).unwrap())
            .arg(serde_json::to_string(EXPORTS).unwrap()),
    );
    let native: Vec<Vec<u32>> = serde_json::from_slice(&observed.stdout).unwrap();
    assert_eq!(&native[1][..4], &[12, 4, 14, 8]);
    let entries: Vec<_> = snapshot
        .function_catalog
        .candidates
        .iter()
        .filter(|candidate| candidate.sources.contains(&FunctionSource::Export))
        .collect();
    assert_eq!(entries.len(), EXPORTS.len());
    for (index, entry) in entries.iter().enumerate() {
        let address = u64::from(entry.rva);
        if index >= 3 {
            check_fixed_dispatcher(&snapshot, address, &values, &native[index], index == 4);
            continue;
        }
        let original = snapshot.lift_ir(address, 100).unwrap();
        let ast = leaf_ast(&snapshot, &original);
        let [table] = original.jump_tables.as_slice() else {
            panic!("missing fixture table")
        };
        assert!(table.outside_loader_slots);
        assert!(matches!(table.encoding, Encoding::RelativeI32 { .. }));
        let reduced = dispatchers(&original, Cancellation::NEVER).unwrap();
        assert_eq!(reduced.report.changes.len(), [3, 1, 0][index]);
        assert_eq!(reduced.report.pruned.len(), [6, 0, 0][index]);
        assert!(reduced.report.skipped.is_none());
        let edits = Options {
            dispatchers: true,
            ..Default::default()
        };
        let view = snapshot
            .decompile_with_simplifications(address, 100, edits, Cancellation::NEVER)
            .unwrap();
        assert_eq!(view.dispatcher_reduction, Some(reduced.report.clone()));
        let previous = snapshot.decompile(address, 100).unwrap();
        assert!(previous.source.contains("switch ("));
        assert_eq!(view.source.contains("switch ("), index != 0);

        let mut slots = BTreeMap::new();
        for case in &table.cases {
            assert_eq!(
                &raw[case.file_offset..case.file_offset + case.bytes.len()],
                case.bytes
            );
            slots.insert(case.entry_va, case.bytes.clone());
            if let Some(remap) = &case.remap {
                assert_eq!(
                    &raw[remap.file_offset..remap.file_offset + remap.bytes.len()],
                    remap.bytes
                );
                slots.insert(remap.entry_va, remap.bytes.clone());
            }
        }
        let prepare = |input: u32, slot_override: Option<(u64, bool)>| {
            let mut machine = Machine::default();
            machine.set_register(Gpr::Rcx, input.into());
            machine.set_register(Gpr::Rsp, 0x4000);
            for register in [Gpr::R9, Gpr::R10, Gpr::R11] {
                machine.set_register(register, 0x5442_1929_ffff_7878);
            }
            machine
                .map_memory(0x4000, 0x8000u64.to_le_bytes().to_vec(), false)
                .unwrap();
            for (&va, bytes) in &slots {
                let mut bytes = bytes.clone();
                match slot_override {
                    Some((address, false)) if va == address => continue,
                    Some((address, true)) if va == address => bytes[0] ^= 1,
                    _ => {}
                }
                machine.map_memory(va, bytes, false).unwrap();
            }
            machine
        };
        let state = |result: aletheia_core::ir::evaluate::Execution| {
            let registers = [
                Gpr::Rax,
                Gpr::Rcx,
                Gpr::Rsp,
                Gpr::R8,
                Gpr::R9,
                Gpr::R10,
                Gpr::R11,
            ];
            (
                registers.map(|register| result.machine.register(register)),
                result.machine.flags,
            )
        };
        let selected = reduced.simplified.as_ref().unwrap_or(&original);
        assert_eq!(selected.jump_tables.len(), usize::from(index != 0));
        assert_eq!(selected.shortcut_reads.len(), [2, 1, 0][index]);
        if index == 0 {
            let mut unordered = selected.clone();
            unordered.shortcut_reads.swap(0, 1);
            assert!(matches!(
                prepare(0, None).run(&unordered, 100),
                Err(EvalError::InvalidOperand)
            ));
        }
        for (&input, &expected) in values.iter().zip(&native[index]) {
            let original_state =
                state(compare_leaf(&ast, &original, 100, || prepare(input, None)).unwrap());
            assert_eq!(original_state.0[0], u64::from(expected));
            let simplified_state = state(prepare(input, None).run(selected, 100).unwrap());
            assert_eq!(
                original_state, simplified_state,
                "input {input:#x} at RVA {address:#x}"
            );
        }
        if index < 2 {
            let case = reduced.report.changes[0]
                .table
                .as_ref()
                .unwrap()
                .case
                .as_ref()
                .unwrap();
            let slot = if index == 0 {
                case.entry_va
            } else {
                case.remap.as_ref().unwrap().entry_va
            };
            assert!(matches!(prepare(0, Some((slot, true))).run(selected, 100),
                Err(EvalError::ChangedShortcutRead { va, .. }) if va == slot));
            assert!(matches!(prepare(0, Some((slot, false))).run(selected, 100),
                Err(EvalError::Memory { address, .. }) if address == slot));
            let mut unqualified = original.clone();
            unqualified.jump_tables[0].outside_loader_slots = false;
            let fallback = dispatchers(&unqualified, Cancellation::NEVER).unwrap();
            assert_eq!(fallback.report.changes.len(), usize::from(index == 0));
            assert!(
                fallback
                    .report
                    .changes
                    .iter()
                    .all(|change| !change.matched_case)
            );
        }
        println!(
            "{} native comparisons and modeled state checks at RVA {address:#x}",
            values.len()
        );
    }
}

fn check_fixed_dispatcher(
    snapshot: &AnalysisSnapshot,
    address: u64,
    inputs: &[u32],
    native: &[u32],
    pointer: bool,
) {
    use aletheia_core::cancellation::Cancellation;
    use aletheia_core::ir::simplify::dispatchers;
    let original = snapshot.lift_ir(address, 100).unwrap();
    let ast = leaf_ast(snapshot, &original);
    let [evidence] = original.indirect_targets.as_slice() else {
        panic!("missing fixed dispatch")
    };
    let reduced = dispatchers(&original, Cancellation::NEVER).unwrap();
    let [change] = reduced.report.changes.as_slice() else {
        panic!("{:#?}", reduced.report)
    };
    assert_eq!(change.indirect.as_ref(), Some(evidence));
    assert_eq!(change.target.va, evidence.target_va);
    assert!(change.flags_overwritten_at.is_none());
    assert_eq!(change.selector.is_none(), pointer);
    assert_eq!(reduced.report.pruned, change.bypassed);
    let simplified = reduced.simplified.as_ref().unwrap();
    assert!(simplified.indirect_targets.is_empty());
    assert_eq!(simplified.shortcut_reads.len(), usize::from(pointer));
    let prepare = |input: u32, pointer_bytes: Option<[u8; 8]>| {
        let mut model = Machine::default();
        model.set_register(Gpr::Rcx, input.into());
        model.set_register(Gpr::Rsp, 0x4000);
        model
            .map_memory(0x4000, 0x8000u64.to_le_bytes().to_vec(), false)
            .unwrap();
        if let (Some(slot), Some(bytes)) = (evidence.pointer_slots.first(), pointer_bytes) {
            model.map_memory(slot.va, bytes.to_vec(), false).unwrap();
        }
        model
    };
    let pointer_bytes = evidence.pointer_slots.first().map(|slot| slot.bytes);
    for (&input, &expected) in inputs.iter().zip(native) {
        let before = compare_leaf(&ast, &original, 64, || prepare(input, pointer_bytes)).unwrap();
        let after = prepare(input, pointer_bytes).run(simplified, 64).unwrap();
        assert_eq!(before.machine.register(Gpr::Rax), u64::from(expected));
        for register in [Gpr::Rax, Gpr::Rcx, Gpr::Rsp, Gpr::R10] {
            assert_eq!(
                before.machine.register(register),
                after.machine.register(register)
            );
        }
        assert_eq!(before.machine.flags, after.machine.flags);
    }
    if pointer {
        let mut changed = pointer_bytes.unwrap();
        changed[0] ^= 1;
        let slot = evidence.pointer_slots[0].va;
        assert!(
            matches!(prepare(0, Some(changed)).run(simplified, 64), Err(EvalError::ChangedShortcutRead { va, .. }) if va == slot)
        );
        assert!(
            matches!(prepare(0, None).run(simplified, 64), Err(EvalError::Memory { address, .. }) if address == slot)
        );
    }
    println!(
        "{} native comparisons and modeled state checks at RVA {address:#x}",
        inputs.len()
    );
}

#[test]
#[ignore = "requires the MSVC x64 assembler, linker, and Windows Python"]
fn win64_mixed_boolean_arithmetic_matches_native_and_rendered_code() {
    use MbaRule::*;
    use aletheia_core::cancellation::Cancellation;
    use aletheia_core::ir::simplify::{MbaRule, Options, mixed_boolean_arithmetic};

    const CASES: &[(&str, Width, Option<MbaRule>)] = &[
        ("neg8", Width::W8, Some(NotPlusOne)),
        ("sum_lea64", Width::W64, Some(XorPlusDoubleAnd)),
        ("or_plus_and32", Width::W32, Some(OrPlusAnd)),
        ("double_or_minus_xor16", Width::W16, Some(DoubleOrMinusXor)),
        ("xor_plus_and32", Width::W32, Some(XorPlusAnd)),
        ("or_minus_and64", Width::W64, Some(OrMinusAnd)),
        ("or_minus_xor32", Width::W32, Some(OrMinusXor)),
        ("opposite_masks64", Width::W64, Some(OppositeMasks)),
        ("or_and_not_and32", Width::W32, Some(OrAndNotAnd)),
        (
            "xor_minus_double_not_and32",
            Width::W32,
            Some(XorMinusDoubleNotAnd),
        ),
        ("live_carry32", Width::W32, Some(XorPlusDoubleAnd)),
        ("mixed_width32", Width::W32, None),
        ("different_origin32", Width::W32, None),
    ];
    const REFERENCE: &str = r#"
import ctypes, json, sys
fixture = ctypes.WinDLL(sys.argv[1])
results = []
values = json.loads(sys.argv[2])
for name, width in json.loads(sys.argv[3]):
    function = getattr(fixture, name)
    function.argtypes = (ctypes.c_uint64, ctypes.c_uint64)
    function.restype = getattr(ctypes, f'c_uint{width}')
    results.append([function(x, y) for x, y in values])
print(json.dumps(results))
"#;
    let scratch = new_scratch();
    let exports: Vec<_> = CASES.iter().map(|&(name, _, _)| name).collect();
    let fixture = build_masm_fixture("ir_mba", &exports, &scratch);
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
    let mut inputs = vec![
        (0, 0),
        (1, u64::MAX),
        (0x8000_0000, 0x8000_0000),
        (0x8000_0000_0000_0000, 0x8000_0000_0000_0000),
        (u64::MAX, u64::MAX),
        (0xaaaa_aaaa, 0x7fff_ffff),
        (0x80, 0xff),
        (0x8000, 0xffff),
    ];
    inputs.extend((0_u64..256).map(|value| {
        (
            value.wrapping_mul(0x9e37_79b9_7f4a_7c15),
            value.rotate_left(47).wrapping_mul(0xbf58_476d_1ce4_e5b9),
        )
    }));
    let run_native = |dll: &Path, exports: &[(&str, u32)]| -> Vec<Vec<u64>> {
        let observed = checked_output(
            Command::new(env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into()))
                .args(["-I", "-c", REFERENCE])
                .arg(dll)
                .arg(serde_json::to_string(&inputs).unwrap())
                .arg(serde_json::to_string(exports).unwrap()),
        );
        serde_json::from_slice(&observed.stdout).unwrap()
    };
    let native = run_native(
        &fixture,
        &CASES
            .iter()
            .map(|&(name, width, _)| (name, width.bits()))
            .collect::<Vec<_>>(),
    );
    assert_eq!(native[10][2], 0);
    assert_eq!(native[10][5], u64::from(0x2aaa_aaa9_u32 ^ 0xa5a5_0a5a));
    let entries: Vec<_> = snapshot
        .function_catalog
        .candidates
        .iter()
        .filter(|candidate| candidate.sources.contains(&FunctionSource::Export))
        .collect();
    assert_eq!(entries.len(), CASES.len());
    for (index, (entry, &(name, width, expected))) in entries.iter().zip(CASES).enumerate() {
        let address = u64::from(entry.rva);
        let ir = snapshot.lift_ir(address, 60).unwrap();
        let ast = leaf_ast(&snapshot, &ir);
        let evidence = mixed_boolean_arithmetic(&ir, Cancellation::NEVER).unwrap();
        assert_eq!(
            evidence
                .changes
                .iter()
                .map(|change| change.rule)
                .collect::<Vec<_>>(),
            expected.into_iter().collect::<Vec<_>>(),
            "{name} {evidence:#?}"
        );
        assert!(evidence.skipped.is_none());
        let original = snapshot.decompile(address, 60).unwrap();
        let view = snapshot
            .decompile_with_simplifications(
                address,
                60,
                Options {
                    mba: true,
                    ..Default::default()
                },
                Cancellation::NEVER,
            )
            .unwrap();
        assert!(original.mba_reduction.is_none());
        assert_eq!(view.mba_reduction, Some(evidence.clone()));
        assert_eq!(original.source == view.source, expected.is_none());
        if let Some(change) = evidence.changes.first() {
            assert_eq!(change.width, width);
            assert_eq!(change.original_flag_effects.is_none(), name == "sum_lea64");
            assert!(
                view.source_locations
                    .iter()
                    .any(|line| line.address == change.source.va)
            );
        }
        let state = |x, y| {
            let mut model = Machine::default();
            model.set_register(Gpr::Rcx, x);
            model.set_register(Gpr::Rdx, y);
            model.set_register(Gpr::Rsp, 0x4000);
            model
                .map_memory(0x4000, 0x8000u64.to_le_bytes().to_vec(), false)
                .unwrap();
            model
        };
        for (&(x, y), &observed) in inputs.iter().zip(&native[index]) {
            let execution = compare_leaf(&ast, &ir, 60, || state(x, y)).unwrap();
            assert_eq!(
                execution.machine.register(Gpr::Rax) & width.mask(),
                observed,
                "{name} ({x:#x}, {y:#x})"
            );
            if let Some(rule) = expected
                && name != "live_carry32"
            {
                assert_eq!(
                    rule.evaluate(width, x, y),
                    observed,
                    "{name} ({x:#x}, {y:#x})"
                );
            }
        }
        if name == "live_carry32" {
            check_fixture_c(&snapshot, address, name, &native[index], |dll| {
                run_native(dll, &[(name, 32)]).pop().unwrap()
            });
            assert!(view.source.contains("/* original flags */"));
            assert!(view.source.contains("if (!(flags.CF))"));
            let compiled = build_rendered_mba_carry(&view, &scratch);
            let rendered = run_native(&compiled, &[(view.name.as_str(), 32)]);
            assert_eq!(rendered[0], native[index]);
            let rebuilt = AnalysisSnapshot::from_bytes(fs::read(compiled).unwrap());
            let entry = rebuilt
                .function_catalog
                .candidates
                .iter()
                .find(|entry| entry.sources.contains(&FunctionSource::Export))
                .unwrap();
            let rebuilt_ir = rebuilt.lift_ir(u64::from(entry.rva), 60).unwrap();
            let rebuilt_ast = leaf_ast(&rebuilt, &rebuilt_ir);
            for (&(x, y), &returned) in inputs.iter().zip(&rendered[0]) {
                let execution =
                    compare_leaf(&rebuilt_ast, &rebuilt_ir, 60, || state(x, y)).unwrap();
                assert_eq!(
                    execution.machine.register(Gpr::Rax) & width.mask(),
                    returned
                );
            }
            println!(
                "recompiled carry: {} AST, IR, and native comparisons",
                inputs.len()
            );
        }
        println!(
            "{} native comparisons at RVA {address:#x} ({name})",
            inputs.len()
        );
    }
}

fn build_rendered_mba_carry(
    view: &aletheia_core::decompile::DecompiledFunction,
    scratch: &Path,
) -> PathBuf {
    const HEADER: &str = r#"
typedef struct { int CF; } TestFlags;
static uint32_t xor32(uint32_t a, uint32_t b, TestFlags *flags) { flags->CF = 0; return a ^ b; }
static uint32_t and32(uint32_t a, uint32_t b, TestFlags *flags) { flags->CF = 0; return a & b; }
static uint32_t shl32(uint32_t a, int n, TestFlags *flags) { flags->CF = (a >> (32 - n)) & 1; return a << n; }
static uint32_t add32(uint32_t a, uint32_t b, TestFlags *flags) {
    uint64_t sum = (uint64_t)a + b;
    flags->CF = sum >> 32;
    return (uint32_t)sum;
}
"#;
    let (signature, body) = view.source.split_once('{').unwrap();
    let code = format!(
        "{HEADER}\n__declspec(dllexport) {signature}{{\n    uint32_t eax = 0, ecx = arg1, edx = arg2;\n    TestFlags flags = {{0}};\n{body}"
    );
    let source = scratch.join("rendered_mba_carry.c");
    fs::write(&source, c_runtime::unit(&code)).unwrap();
    build(&msvc_x64_cl(), &source, scratch, "/O2")
}

#[test]
#[ignore = "requires the MSVC x64 assembler, linker, and Windows Python"]
fn win64_recovers_stack_strings_at_the_first_call() {
    use aletheia_core::cancellation::Cancellation;
    use aletheia_core::ir::deobf::{Input, InputOrigin, MemoryInput, RegisterInput};
    use aletheia_core::ir::simplify::Options;
    use aletheia_core::ir::strings::Encoding;

    const EXPORTS: &[&str] = &[
        "observe_strings",
        "missing_terminator",
        "unknown_branch",
        "unknown_write",
        "loop_budget",
    ];
    let fixture = build_masm_fixture("ir_strings", EXPORTS, &new_scratch());
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
    let entries: Vec<_> = snapshot
        .function_catalog
        .candidates
        .iter()
        .filter(|entry| entry.sources.contains(&FunctionSource::Export))
        .collect();
    assert_eq!(entries.len(), EXPORTS.len());
    let options = Options {
        strings: true,
        ..Options::default()
    };
    let [complete, missing, branch, written, budget] = &entries[..] else {
        unreachable!()
    };
    let frame = snapshot
        .analyze_ir(u64::from(complete.rva), 100)
        .unwrap()
        .frame;
    assert!(!frame.partial, "{:?}", frame.warnings);
    let [indexed] = frame.indexed_stack_accesses.as_slice() else {
        panic!("{:?}", frame.indexed_stack_accesses);
    };
    assert_eq!((indexed.entry_start, indexed.entry_end), (-40, -29));
    assert_eq!(indexed.address.index, Some(Gpr::R10));
    assert_eq!(indexed.width, Width::W8);
    let [site] = frame.call_sites.as_slice() else {
        panic!("{:?}", frame.call_sites)
    };
    assert_eq!(
        site.arguments
            .iter()
            .map(|argument| argument.nul_terminated_unit)
            .collect::<Vec<_>>(),
        [Some(Width::W8), Some(Width::W16), Some(Width::W8)]
    );
    let get = |rva: u32| {
        snapshot
            .decompile_with_simplifications(u64::from(rva), 100, options, Cancellation::NEVER)
            .unwrap()
    };
    let output = get(complete.rva);
    let original = snapshot.decompile(u64::from(complete.rva), 100).unwrap();
    assert!(original.string_recovery.is_none());
    let without_annotations = output.source.lines().map(|line| {
        line.split_once(" /* modeled arg")
            .map_or(line, |(body, _)| body)
    });
    assert!(original.source.lines().eq(without_annotations));
    assert!(output.source.contains("modeled arg3 = \"Model bytes\""));
    let report = output.string_recovery.unwrap();
    assert!(report.skipped.is_none());
    assert_eq!(report.steps, 83);
    let ir = snapshot.lift_ir(u64::from(complete.rva), 100).unwrap();
    let evidence = snapshot
        .decompile_with_renderer(
            u64::from(complete.rva),
            100,
            options,
            Renderer::Ast,
            Cancellation::NEVER,
        )
        .unwrap();
    let c_preview = snapshot
        .decompile_with_renderer(
            u64::from(complete.rva),
            100,
            options,
            Renderer::C,
            Cancellation::NEVER,
        )
        .unwrap();
    for (view, dialect) in [(&evidence, Dialect::Evidence), (&c_preview, Dialect::C)] {
        assert_eq!(
            view.dialect,
            Some(dialect),
            "{}\n{:#?}",
            view.source,
            frame.call_sites
        );
        assert_eq!(view.string_recovery.as_ref(), Some(&report));
        let annotations: Vec<_> = view
            .tokens
            .iter()
            .filter(|token| token.target_va.is_some())
            .collect();
        assert_eq!(annotations.len(), report.strings.len(), "{}", view.source);
        for (token, string) in annotations.into_iter().zip(&report.strings) {
            let text = &view.source[token.start..token.start + token.len];
            assert!(
                text.contains(&format!("modeled arg{} =", string.argument)),
                "{text}"
            );
            assert!(text.contains(&string.text), "{text}");
            assert_eq!(token.target_va, Some(string.writes[0].va));
            let expr = &view.ast.as_ref().unwrap().exprs[token.expr.unwrap().0 as usize];
            assert!(matches!(expr.kind, ast::ExprKind::Intrinsic {
                native: Some(ast::NativeIntrinsic::Call { source, .. }), ..
            } if Some(source) == report.call));
        }
    }
    let section = snapshot
        .pe
        .sections
        .iter()
        .find(|section| section.name == ".rdata")
        .unwrap();
    let raw = section.raw_ptr as usize;
    let pages = vec![MemoryInput {
        va: snapshot.pe.image_base + u64::from(section.vaddr),
        bytes: snapshot
            .file_bytes(raw..raw + section.raw_size as usize)
            .unwrap()
            .to_vec(),
    }];
    let inputs = (0..64_u32)
        .map(|index| Input {
            index,
            origin: InputOrigin::Supplied,
            registers: vec![RegisterInput {
                register: Gpr::Rcx,
                value: u64::from(index.wrapping_mul(0x9e37_79b9)),
            }],
            xmm: Vec::new(),
            memory: Vec::new(),
        })
        .collect();
    let validation = eval::validate_inputs(
        evidence.ast.as_ref().unwrap(),
        &ir,
        inputs,
        pages,
        Cancellation::NEVER,
    )
    .unwrap();
    assert_ast_validation(&validation, "observe_strings", &evidence);
    for (entry, name) in [
        (*missing, "missing_terminator"),
        (*branch, "unknown_branch"),
        (*written, "unknown_write"),
    ] {
        assert_seeded_ast_validation(&snapshot, u64::from(entry.rva), name);
        for renderer in [Renderer::Ast, Renderer::C] {
            let view = snapshot
                .decompile_with_renderer(
                    u64::from(entry.rva),
                    100,
                    options,
                    renderer,
                    Cancellation::NEVER,
                )
                .unwrap();
            assert!(
                view.tokens.iter().all(|token| token.target_va.is_none()),
                "{name}"
            );
            if renderer == Renderer::C {
                assert_eq!(view.dialect, Some(Dialect::C), "{name}\n{}", view.source);
                assert!(
                    view.source.contains("aletheia_call_") && !view.source.contains("local_"),
                    "{name}\n{}",
                    view.source
                );
            }
        }
    }
    let call = report.call.unwrap();
    assert!(
        ir.instructions
            .iter()
            .any(|instruction| instruction.source == call
                && matches!(instruction.operation, Operation::Call { .. }))
    );
    let candidates = report
        .strings
        .iter()
        .map(|string| {
            (
                string.argument,
                string.text.as_str(),
                string.encoding,
                string.byte_len,
                string.writes.len(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        candidates,
        [
            (1, "Aletheia", Encoding::Ascii, 8, 2),
            (2, "Wide 2", Encoding::Utf16Le, 12, 4),
            (3, "Model bytes", Encoding::Ascii, 11, 2)
        ]
    );
    for string in &report.strings {
        assert!(string.writes.iter().all(
            |source| source.va < call.va && ir.instructions.iter().any(|i| i.source == *source)
        ));
    }
    assert!(
        report.strings[2]
            .writes
            .iter()
            .any(|source| source.rva == Some(0x1051))
    );

    const REFERENCE: &str = r#"
import ctypes, sys
fixture = ctypes.WinDLL(sys.argv[1])
observe = fixture.observe_strings
observe.argtypes = (ctypes.c_uint32,)
observe.restype = ctypes.c_uint32
print(observe(0))
"#;
    let native = checked_output(
        Command::new(env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into()))
            .args(["-I", "-c", REFERENCE])
            .arg(fixture),
    );
    let checksum = report
        .strings
        .iter()
        .flat_map(|string| string.text.chars())
        .map(u32::from)
        .sum::<u32>();
    assert_eq!(
        std::str::from_utf8(&native.stdout)
            .unwrap()
            .trim()
            .parse::<u32>()
            .unwrap(),
        checksum
    );
    let hook = format!("aletheia_call_{:x}", site.target_rva);
    let ast = c_preview.ast.as_ref().unwrap();
    assert_eq!(ast.signature.parameters.len(), 1);
    let symbol = &ast.signature.name;
    let mapped_base = snapshot.pe.image_base + 0x1_0000_0000;
    let rdata_rva = section.vaddr;
    let image = mapped_base + u64::from(rdata_rva);
    let rebuilt = format!(
        r#"
static unsigned addresses, reads, calls, bad;
static const uint8_t encoded[11] = {{0x17,0x35,0x3e,0x3f,0x36,0x7a,0x38,0x23,0x2e,0x3f,0x29}};
uint64_t aletheia_image_address(uint32_t rva) {{
    ++addresses;
    if (rva != {rdata_rva:#x}U) {{ bad = 1; return 0; }}
    return {mapped_base:#x}ULL + rva;
}}
uint8_t load_u8(uint64_t address) {{
    if (reads >= 11 || address != {image:#x}ULL + reads) {{ bad = 1; return 0; }}
    return encoded[reads++];
}}
static void write_bytes(uint64_t address, uint64_t value, unsigned n) {{
    uint8_t *p = (uint8_t *)address;
    for (unsigned i = 0; i < n; ++i) p[i] = (uint8_t)(value >> (8 * i));
}}
void store_u8(uint64_t address, uint8_t value) {{ write_bytes(address, value, 1); }}
void store_u16(uint64_t address, uint16_t value) {{ write_bytes(address, value, 2); }}
void store_u32(uint64_t address, uint32_t value) {{ write_bytes(address, value, 4); }}
void store_u64(uint64_t address, uint64_t value) {{ write_bytes(address, value, 8); }}
static uint32_t sum(const uint8_t *p, const char *expected, unsigned width) {{
    uint32_t total = 0;
    do {{
        if (p[0] != (uint8_t)*expected || (width == 2 && p[1] != 0)) {{
            bad = 1;
            return 0;
        }}
        total += p[0];
        p += width;
    }} while (*expected++);
    return total;
}}
uint32_t {hook}(void *ascii, void *wide, void *decoded) {{
    ++calls;
    uint32_t a = sum(ascii, "Aletheia", 1);
    uint32_t b = sum(wide, "Wide 2", 2);
    uint32_t c = sum(decoded, "Model bytes", 1);
    return a + b + c;
}}
#define {symbol} projected
{}
#undef {symbol}
__declspec(dllexport) uint32_t func_1000(uint32_t arg) {{
    addresses = reads = calls = bad = 0;
    uint32_t result = projected(arg);
    return addresses == 1 && reads == 11 && calls == 1 && !bad ? result : ~result;
}}
"#,
        c_preview.source,
    );
    let cases: Vec<_> = (0..64_u32)
        .map(|index| ([index.wrapping_mul(0x9e37_79b9)], checksum))
        .collect();
    assert_win64_c_export_returns(&rebuilt, &cases);
    for entry in [missing, written] {
        let report = get(entry.rva).string_recovery.unwrap();
        assert!(report.call.is_some() && report.strings.is_empty() && report.skipped.is_none());
    }
    for (entry, error) in [
        (branch, "uninitialized register"),
        (budget, "step budget exhausted"),
    ] {
        let report = get(entry.rva).string_recovery.unwrap();
        assert!(report.call.is_none() && report.strings.is_empty());
        assert!(
            report
                .skipped
                .as_ref()
                .is_some_and(|reason| reason.contains(error))
        );
    }
    let spin = snapshot.lift_ir(u64::from(budget.rva), 100).unwrap();
    let spin_ast = leaf_ast(&snapshot, &spin);
    let state = || {
        let mut machine = Machine::default();
        machine
            .map_memory(0x8000, 0x30_0000u64.to_le_bytes().to_vec(), false)
            .unwrap();
        machine.set_register(Gpr::Rsp, 0x8000);
        machine
    };
    assert!(matches!(
        state().run(&spin, 64),
        Err(EvalError::StepBudget(_))
    ));
    assert!(matches!(
        eval::run(
            spin_ast.ast.as_ref().unwrap(),
            state(),
            64,
            Cancellation::NEVER
        ),
        Err(eval::Error::StepBudget(64))
    ));
    println!(
        "modeled {} strings after {} steps at RVA {:#x}, native checksum {checksum}",
        report.strings.len(),
        report.steps,
        call.rva.unwrap()
    );
}

#[test]
#[ignore = "requires the MSVC x64 assembler, linker, and Windows Python"]
fn win64_c_preview_proves_zero_terminated_private_buffers() {
    use aletheia_core::cancellation::Cancellation;

    const EXPORTS: &[&str] = &[
        "sentinel_filled",
        "sentinel_no_nul",
        "sentinel_skipped_nul",
        "sentinel_clobbered_nul",
        "sentinel_hole",
        "sentinel_wrong_stride",
        "sentinel_pointer_result",
    ];
    let fixture = build_masm_fixture("ir_strings", EXPORTS, &new_scratch());
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
    let pe = snapshot
        .pe_metadata(Cancellation::NEVER)
        .unwrap()
        .exports
        .unwrap();
    let entry = |name| {
        u64::from(
            pe.entries
                .iter()
                .find(|entry| entry.names.iter().any(|export| export.text == name))
                .unwrap()
                .target_rva,
        )
    };
    for &name in &EXPORTS[1..] {
        let rva = entry(name);
        let view = render_native(&snapshot, rva, 128, Renderer::C);
        assert_eq!(
            view.dialect,
            Some(Dialect::Evidence),
            "{name}\n{}",
            view.source
        );
        let calls = snapshot.analyze_ir(rva, 128).unwrap().frame.call_sites;
        assert_eq!(
            calls
                .first()
                .and_then(|call| call.arguments.first())
                .and_then(|argument| argument.nul_terminated_unit),
            (!["sentinel_wrong_stride", "sentinel_pointer_result"].contains(&name))
                .then_some(Width::W8),
            "{name}: {calls:#?}",
        );
        println!("{name} retains Evidence");
    }
    let rva = entry(EXPORTS[0]);
    let analysis = snapshot.analyze_ir(rva, 128).unwrap();
    let view = render_native(&snapshot, rva, 128, Renderer::C);
    assert_eq!(view.dialect, Some(Dialect::C), "{}", view.source);
    let target = analysis.frame.call_sites[0].target_rva;
    let symbol = &view.ast.as_ref().unwrap().signature.name;
    let rebuilt = format!(
        r#"
void store_u8(uint64_t address, uint8_t value) {{ *(uint8_t *)address = value; }}
uint32_t aletheia_call_{target:x}(void *address) {{
    const uint8_t *p = address;
    uint32_t sum = 0;
    while (*p) sum += *p++;
    return sum;
}}
#define {symbol} projected
{}
#undef {symbol}
__declspec(dllexport) uint32_t func_1000(uint32_t arg) {{ return projected(arg); }}
"#,
        view.source,
    );
    const NATIVE: &str = r#"
import ctypes, json, sys
read = ctypes.WinDLL(sys.argv[1]).sentinel_filled
read.argtypes = [ctypes.c_uint32]
read.restype = ctypes.c_uint32
print(json.dumps([read(value) for value in range(256)]))
"#;
    let output = checked_output(
        Command::new(env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into()))
            .args(["-I", "-c", NATIVE])
            .arg(&fixture),
    );
    let returns: Vec<u32> = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(returns.len(), 256);
    let cases: Vec<_> = (0..256).map(|index| [index]).zip(returns).collect();
    assert_win64_c_export_returns(&rebuilt, &cases);
}

#[test]
#[ignore = "requires the MSVC x64 assembler, linker, and Windows Python"]
fn win64_c_preview_proves_relocated_sentinel_lengths() {
    use aletheia_core::cancellation::Cancellation;

    const EXPORTS: &[&str] = &[
        "sentinel_length_registers",
        "sentinel_length_slots",
        "sentinel_length_no_nul",
        "sentinel_length_returns_address",
        "sentinel_length_returns_slot_address",
        "sentinel_length_address_flags",
        "sentinel_length_reads_home",
        "sentinel_length_reads_register",
        "sentinel_length_reads_flags",
    ];
    let fixture = build_masm_fixture("ir_strings", EXPORTS, &new_scratch());
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
    let exports = snapshot
        .pe_metadata(Cancellation::NEVER)
        .unwrap()
        .exports
        .unwrap();
    let entry = |name| {
        u64::from(
            exports
                .entries
                .iter()
                .find(|entry| entry.names.iter().any(|export| export.text == name))
                .unwrap()
                .target_rva,
        )
    };
    for (name, terminator_proof) in [
        ("sentinel_length_no_nul", Some(Width::W8)),
        ("sentinel_length_returns_address", None),
        ("sentinel_length_returns_slot_address", None),
        ("sentinel_length_address_flags", None),
        ("sentinel_length_reads_home", Some(Width::W8)),
        ("sentinel_length_reads_register", Some(Width::W8)),
        ("sentinel_length_reads_flags", Some(Width::W8)),
    ] {
        let rva = entry(name);
        let view = render_native(&snapshot, rva, 128, Renderer::C);
        assert_eq!(
            view.dialect,
            Some(Dialect::Evidence),
            "{name}\n{}",
            view.source
        );
        let analysis = snapshot.analyze_ir(rva, 128).unwrap();
        let call = &analysis.frame.call_sites[0];
        assert_eq!(
            call.arguments
                .first()
                .and_then(|argument| argument.nul_terminated_unit),
            terminator_proof,
            "{name}"
        );
    }

    let cases: Vec<_> = (0..256u32)
        .map(|seed| {
            let mut bytes = [seed as u8 | 1; 4];
            let length = (seed % 5) as usize;
            if let Some(terminator) = bytes.get_mut(length) {
                *terminator = 0;
            }
            ([u32::from_le_bytes(bytes)], length as u32)
        })
        .collect();
    for &name in &EXPORTS[..2] {
        let rva = entry(name);
        let caller = render_native(&snapshot, rva, 128, Renderer::C);
        assert_eq!(
            caller.dialect,
            Some(Dialect::C),
            "{name}\n{}",
            caller.source
        );
        let analysis = snapshot.analyze_ir(rva, 128).unwrap();
        let call = &analysis.frame.call_sites[0];
        assert!(call.closed_integer_leaf, "{name}");
        assert_eq!(
            call.arguments[0].nul_terminated_unit,
            Some(Width::W8),
            "{name}"
        );
        assert!(
            call.pointer_memory
                .is_some_and(|memory| memory.reads && !memory.writes)
        );
        let callee = render_native(&snapshot, u64::from(call.target_rva), 128, Renderer::C);
        assert_eq!(
            callee.dialect,
            Some(Dialect::C),
            "{name}\n{}",
            callee.source
        );

        let symbol = &caller.ast.as_ref().unwrap().signature.name;
        let target = call.target_rva;
        let rebuilt = format!(
            r#"
void store_u8(uint64_t address, uint8_t value) {{ *(uint8_t *)address = value; }}
void store_u32(uint64_t address, uint32_t value) {{
    for (uint32_t byte = 0; byte < 4; ++byte)
        store_u8(address + byte, (uint8_t)(value >> (8U * byte)));
}}
uint64_t aletheia_call_{target:x}(void *pointer) {{
    const uint8_t *start = pointer;
    const uint8_t *end = start;
    while (*end) ++end;
    return (uint64_t)(end - start);
}}
#define {symbol} projected
{}
#undef {symbol}
__declspec(dllexport) uint32_t func_1000(uint32_t arg) {{ return (uint32_t)projected(arg); }}
"#,
            caller.source
        );
        assert_win64_c_export_returns(&rebuilt, &cases);
    }
}

#[test]
#[ignore = "requires the MSVC x64 assembler, linker, and Windows Python"]
fn win64_c_preview_reads_pointees_at_their_original_addresses() {
    use aletheia_core::cancellation::Cancellation;

    const EXPORTS: &[&str] = &[
        "pointee_read",
        "pointee_read_forwarded",
        "pointee_read_private",
        "pointee_write",
        "pointee_write_forwarded",
        "pointee_read_after_write",
        "pointee_read_after_write_forwarded",
    ];
    let fixture = build_masm_fixture("ir_strings", EXPORTS, &new_scratch());
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
    let exports = snapshot
        .pe_metadata(Cancellation::NEVER)
        .unwrap()
        .exports
        .unwrap();
    let entry = |name| {
        u64::from(
            exports
                .entries
                .iter()
                .find(|entry| entry.names.iter().any(|export| export.text == name))
                .unwrap()
                .target_rva,
        )
    };
    let caller = entry("pointee_read_forwarded");
    let analysis = snapshot.analyze_ir(caller, 128).unwrap();
    let call = &analysis.frame.call_sites[0];
    assert_eq!(u64::from(call.target_rva), entry("pointee_read"));
    assert!(call.closed_integer_leaf);
    assert!(
        call.pointer_memory
            .is_some_and(|memory| memory.reads && !memory.writes)
    );
    assert_eq!(call.arguments[0].minimum_object_size, Some(8));
    assert!(!call.arguments[0].relocatable_pointer);

    // The write and the later pointee read go through exact accessors in
    // machine order (`win64_c_opaque_pointer_reads_match_native` aliases them).
    let after_write = render_native(
        &snapshot,
        entry("pointee_read_after_write"),
        128,
        Renderer::C,
    );
    assert_eq!(
        after_write.dialect,
        Some(Dialect::C),
        "{}",
        after_write.source
    );
    let store = after_write.source.find("store_u32((").unwrap();
    let read = after_write.source.find("load_u64((").unwrap();
    assert!(store < read, "{}", after_write.source);
    for name in [
        "pointee_read_private",
        "pointee_write",
        "pointee_write_forwarded",
        "pointee_read_after_write_forwarded",
    ] {
        let view = render_native(&snapshot, entry(name), 128, Renderer::C);
        assert_eq!(
            view.dialect,
            Some(Dialect::Evidence),
            "{name}\n{}",
            view.source
        );
    }
    let private = snapshot
        .analyze_ir(entry("pointee_read_private"), 128)
        .unwrap();
    assert!(!private.frame.call_sites[0].arguments[0].relocatable_pointer);
    for name in [
        "pointee_write_forwarded",
        "pointee_read_after_write_forwarded",
    ] {
        let writer = snapshot.analyze_ir(entry(name), 128).unwrap();
        assert!(!writer.frame.call_sites[0].closed_integer_leaf, "{name}");
    }

    let caller = render_native(&snapshot, caller, 128, Renderer::C);
    let callee = render_native(&snapshot, entry("pointee_read"), 128, Renderer::C);
    assert_eq!(caller.dialect, Some(Dialect::C), "{}", caller.source);
    assert_eq!(callee.dialect, Some(Dialect::C), "{}", callee.source);
    assert_eq!(callee.source.matches("load_u64((").count(), 1);
    assert_eq!(callee.source.matches("load_u32((").count(), 1);
    let caller_name = &caller.ast.as_ref().unwrap().signature.name;
    let callee_name = &callee.ast.as_ref().unwrap().signature.name;
    let target = call.target_rva;
    let rebuilt = format!(
        r#"
uint64_t load_u64(uint64_t address) {{ return *(volatile const uint64_t *)address; }}
uint32_t load_u32(uint64_t address) {{ return *(volatile const uint32_t *)address; }}
#define {callee_name} projected_callee
{}
#undef {callee_name}
uint32_t aletheia_call_{target:x}(void *arg) {{ return projected_callee((uint64_t)arg); }}
#define {caller_name} projected
{}
#undef {caller_name}
__declspec(dllexport) uint32_t func_1000(uint32_t arg) {{
    uint64_t root[5] = {{0}};
    uint64_t other[5] = {{0}};
    uint32_t shape = arg & 3;
    uint64_t *pointee = shape == 2 ? root : other;
    pointee[4] = arg * 0x9e3779b9u;
    if (shape >= 2) root[0] = (uint64_t)pointee;
    return projected(shape == 0 ? 0 : (uint64_t)root);
}}
"#,
        callee.source, caller.source
    );
    let cases: Vec<_> = (0..256u32)
        .map(|arg| {
            let result = if arg & 3 >= 2 {
                arg.wrapping_mul(0x9e37_79b9)
            } else {
                0
            };
            ([arg], result)
        })
        .collect();
    assert_win64_c_export_returns(&rebuilt, &cases);
}

#[test]
#[ignore = "requires the MSVC x64 assembler, linker, and Windows Python"]
fn win64_c_keeps_saved_input_pointers_across_read_only_calls() {
    use aletheia_core::cancellation::Cancellation;

    const EXPORTS: &[&str] = &[
        "read_saved_input",
        "read_at_home_end",
        "read_on_join",
        "read_home_save",
        "read_after_push_pointer_call",
        "read_clobbered_home",
        "read_overlapping_home",
        "read_after_writer",
        "read_after_unproved_call",
        "read_home_after_writer",
        "read_home_after_opaque",
        "read_without_full_store",
    ];
    const ABI_CONTROLS: &[(&str, Dialect)] = &[
        ("read_with_rbx", Dialect::C),
        ("read_with_two_saves", Dialect::C),
        ("read_with_rbx_after_writer", Dialect::C),
        ("read_fifth_in_spill", Dialect::C),
        ("write_fifth_in_spill", Dialect::Evidence),
        ("read_after_stack_shift", Dialect::C),
        ("clobber_after_stack_shift", Dialect::Evidence),
        ("read_after_stack_purge", Dialect::Evidence),
        ("read_after_partial_spill", Dialect::Evidence),
        ("read_after_partial_rewrite", Dialect::Evidence),
        ("read_after_full_rewrite", Dialect::C),
        ("read_after_summary", Dialect::C),
        ("read_after_indirect", Dialect::Evidence),
    ];
    // Frame recovery leaves these callers partial: the callee may write the
    // reloaded slot (its home area, a stack argument, or pointer memory), or
    // the call is not a proved direct local call, so the reload may hold a
    // callee-derived address. The writer callers are complete: the closed
    // writer receives only `Unrelated` values, so its call is isolated and
    // publishes nothing. A partial caller carries no call proofs.
    const PARTIAL: &[&str] = &[
        "read_clobbered_home",
        "read_overlapping_home",
        "read_after_unproved_call",
        "write_fifth_in_spill",
        "clobber_after_stack_shift",
        "read_after_stack_purge",
        "read_after_indirect",
    ];
    let names: Vec<_> = EXPORTS
        .iter()
        .copied()
        .chain(ABI_CONTROLS.iter().map(|(name, _)| *name))
        .collect();
    let fixture = build_masm_fixture("ir_spill_calls", &names, &new_scratch());
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
    let exports = snapshot
        .pe_metadata(Cancellation::NEVER)
        .unwrap()
        .exports
        .unwrap();
    let entry = |name| {
        u64::from(
            exports
                .entries
                .iter()
                .find(|entry| entry.names.iter().any(|export| export.text == name))
                .unwrap()
                .target_rva,
        )
    };

    // A proved writer callee cannot move the saved input pointer, so its
    // callers read the pointee after the call through exact accessors
    // (`win64_c_opaque_pointer_reads_match_native` runs them natively).
    let after_writer = |name| matches!(name, "read_after_writer" | "read_home_after_writer");
    for &name in &EXPORTS[5..] {
        let rva = entry(name);
        let view = render_native(&snapshot, rva, 128, Renderer::C);
        let expected = if after_writer(name) {
            Dialect::C
        } else {
            Dialect::Evidence
        };
        assert_eq!(view.dialect, Some(expected), "{name}\n{}", view.source);
        let analysis = snapshot.analyze_ir(rva, 128).unwrap();
        if name == "read_home_after_opaque" {
            assert!(
                analysis
                    .frame
                    .call_sites
                    .iter()
                    .all(|call| { !call.closed_integer_leaf && !call.closed_integer_summary })
            );
            continue;
        }
        let call = &analysis.frame.call_sites[0];
        assert_eq!(analysis.frame.partial, PARTIAL.contains(&name), "{name}");
        // The unproved-call rows are partial callers, so they carry no call
        // proofs.
        if analysis.frame.partial {
            assert!(!call.closed_integer_leaf && !call.closed_integer_summary);
            assert!(call.pointer_memory.is_none(), "{name}");
        } else {
            assert!(call.closed_integer_leaf, "{name}");
            assert_eq!(
                call.pointer_memory.unwrap().writes,
                after_writer(name),
                "{name}"
            );
        }
    }

    for &(name, expected) in ABI_CONTROLS {
        let rva = entry(name);
        let view = render_native(&snapshot, rva, 128, Renderer::C);
        assert_eq!(view.dialect, Some(expected), "{name}\n{}", view.source);
        let analysis = snapshot.analyze_ir(rva, 128).unwrap();
        let call = &analysis.frame.call_sites[0];
        assert_eq!(analysis.frame.partial, PARTIAL.contains(&name), "{name}");
        // The stack-purge and indirect rows are partial callers, so they
        // carry no call proofs.
        if analysis.frame.partial {
            assert!(!call.closed_integer_leaf && !call.closed_integer_summary);
            assert!(call.pointer_memory.is_none(), "{name}");
            continue;
        }
        assert_eq!(call.closed_integer_summary, name == "read_after_summary");
        assert_eq!(
            call.closed_integer_leaf,
            name != "read_after_summary",
            "{name}"
        );
        if name == "read_fifth_in_spill" {
            assert_eq!(call.stack_arguments[0].caller_rsp_offset, 32);
        }
    }

    let analysis = snapshot.analyze_ir(entry(EXPORTS[0]), 128).unwrap();
    let target = analysis.frame.call_sites[0].target_rva;
    let callee = render_native(&snapshot, u64::from(target), 128, Renderer::C);
    assert_eq!(callee.dialect, Some(Dialect::C), "{}", callee.source);
    let callee_name = &callee.ast.as_ref().unwrap().signature.name;
    let mut rebuilt = format!(
        r#"
uint64_t load_u64(uint64_t address) {{ return *(volatile const uint64_t *)address; }}
uint32_t load_u32(uint64_t address) {{ return *(volatile const uint32_t *)address; }}
#define {callee_name} projected_callee
{}
#undef {callee_name}
uint32_t aletheia_call_{target:x}(void *arg) {{ return projected_callee((uint64_t)arg); }}
"#,
        callee.source
    );

    for (&name, projected) in EXPORTS[..5].iter().zip([
        "projected_saved",
        "projected_boundary",
        "projected_join",
        "projected_home",
        "projected_pushed",
    ]) {
        let analysis = snapshot.analyze_ir(entry(name), 128).unwrap();
        let call = &analysis.frame.call_sites[0];
        assert_eq!(call.target_rva, target);
        assert!(call.closed_integer_leaf && !call.pointer_memory.unwrap().writes);
        let view = render_native(&snapshot, entry(name), 128, Renderer::C);
        assert_eq!(view.dialect, Some(Dialect::C), "{name}\n{}", view.source);
        assert!(view.source.contains("load_u64(("));
        assert!(view.source.contains("load_u32(("));
        let symbol = &view.ast.as_ref().unwrap().signature.name;
        rebuilt.push_str(&format!(
            "#define {symbol} {projected}\n{}\n#undef {symbol}\n",
            view.source
        ));
    }
    rebuilt.push_str(
        r#"
__declspec(dllexport) uint32_t func_1000(uint32_t arg) {
    struct {
        uint64_t prefix[4];
        uint32_t callee_value;
        uint32_t caller_value;
    } child = { {0}, arg, arg * 0x9e3779b9u };
    uint64_t root = (uint64_t)&child;
    uint64_t pointer = (uint64_t)&root;
    if (arg % 5 == 0) return projected_saved(pointer);
    if (arg % 5 == 1) return projected_boundary(pointer);
    if (arg % 5 == 2) return projected_home(pointer);
    if (arg % 5 == 3) return projected_pushed(pointer);
    return projected_join(pointer, arg & 1);
}
"#,
    );
    let cases: Vec<_> = (0..256u32)
        .map(|arg| ([arg], arg.wrapping_mul(0x9e37_79b9)))
        .collect();
    assert_win64_c_export_returns(&rebuilt, &cases);
}

#[test]
#[ignore = "requires the MSVC x64 assembler, linker, and Windows Python"]
fn win64_c_reads_fixed_pointee_fields_past_the_diagnostic_limit() {
    use aletheia_core::cancellation::Cancellation;
    use aletheia_core::ir::{Location, Value};

    const EXPORTS: &[&str] = &[
        "read_before_limit",
        "read_at_limit",
        "read_large_after_call",
        "read_wide_forwarded",
        "read_high_positive_offset",
        "write_large_after_call",
        "read_past_offset_end",
        "read_beyond_offset_width",
        "read_negative_disp32",
        "read_min_disp32",
    ];
    let fixture = build_masm_fixture("ir_wide_pointee", EXPORTS, &new_scratch());
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
    let exports = snapshot
        .pe_metadata(Cancellation::NEVER)
        .unwrap()
        .exports
        .unwrap();
    let entry = |name| {
        u64::from(
            exports
                .entries
                .iter()
                .find(|entry| entry.names.iter().any(|export| export.text == name))
                .unwrap()
                .target_rva,
        )
    };

    for &name in &EXPORTS[5..8] {
        let view = render_native(&snapshot, entry(name), 128, Renderer::C);
        assert_eq!(
            view.dialect,
            Some(Dialect::Evidence),
            "{name}\n{}",
            view.source
        );
    }

    for (name, displacement) in [
        ("read_negative_disp32", -8i64),
        ("read_min_disp32", i64::from(i32::MIN)),
    ] {
        let analysis = snapshot.analyze_ir(entry(name), 128).unwrap();
        assert!(
            analysis.ir.instructions.iter().any(|instruction| {
                matches!(
                    instruction.operation,
                    Operation::Move {
                        source: Value::Read {
                            location: Location::Memory { address, width: Width::W32 }
                        },
                        ..
                    } if address.displacement == displacement as u64
                )
            }),
            "{name}"
        );
        // The sign-extended displacement wraps in the exact accessor address.
        let view = render_native(&snapshot, entry(name), 128, Renderer::C);
        assert_eq!(view.dialect, Some(Dialect::C), "{name}\n{}", view.source);
        let wrapped = format!("(uint64_t){:#x}ULL", displacement as u64);
        assert!(
            view.source
                .lines()
                .any(|line| line.contains("load_u32(") && line.contains(&wrapped)),
            "{name}\n{}",
            view.source
        );
    }
    let high = render_native(
        &snapshot,
        entry("read_high_positive_offset"),
        128,
        Renderer::C,
    );
    assert_eq!(high.dialect, Some(Dialect::C), "{}", high.source);
    assert!(high.source.contains("(uint64_t)0x7fffffffULL"));
    assert!(
        high.source
            .lines()
            .any(|line| { line.contains("load_u32(") && line.contains("(uint64_t)0x8ULL") }),
        "{}",
        high.source
    );

    let mut rebuilt = String::from(
        r#"
uint64_t load_u64(uint64_t address) { return *(volatile const uint64_t *)address; }
uint32_t load_u32(uint64_t address) { return *(volatile const uint32_t *)address; }
"#,
    );
    for (&name, displacement) in EXPORTS[..3].iter().zip([0x0ffc, 0x1000, 0x1be8]) {
        let rva = entry(name);
        let analysis = snapshot.analyze_ir(rva, 128).unwrap();
        if displacement < 0x1000 {
            let [layout] = analysis.frame.pointer_layouts.as_slice() else {
                panic!("{name}: {:?}", analysis.frame.pointer_layouts);
            };
            assert_eq!(layout.minimum_size, 0x1000);
        } else {
            assert!(analysis.frame.pointer_layouts.is_empty(), "{name}");
        }

        let read = analysis
            .ir
            .instructions
            .iter()
            .find(|instruction| {
                matches!(
                    instruction.operation,
                    Operation::Move {
                        source: Value::Read {
                            location: Location::Memory { address, width: Width::W32 }
                        },
                        ..
                    } if address.displacement == displacement
                )
            })
            .unwrap();
        let view = render_native(&snapshot, rva, 128, Renderer::C);
        assert_eq!(view.dialect, Some(Dialect::C), "{name}\n{}", view.source);
        assert!(
            view.source_locations.iter().any(|location| {
                location.address == read.source.va
                    && view
                        .source
                        .lines()
                        .nth(location.line - 1)
                        .is_some_and(|line| line.contains("load_u32("))
            }),
            "{name}\n{}",
            view.source
        );
        if let Some(call) = analysis.frame.call_sites.first() {
            let helper = render_native(&snapshot, u64::from(call.target_rva), 128, Renderer::C);
            assert_eq!(helper.dialect, Some(Dialect::C), "{}", helper.source);
            let symbol = &helper.ast.as_ref().unwrap().signature.name;
            rebuilt.push_str(&format!(
                "#define {symbol} aletheia_call_{:x}\n{}\n#undef {symbol}\n",
                call.target_rva, helper.source
            ));
        }
        let symbol = &view.ast.as_ref().unwrap().signature.name;
        rebuilt.push_str(&format!(
            "#define {symbol} projected_{name}\n{}\n#undef {symbol}\n",
            view.source
        ));
    }

    let forwarded = entry("read_wide_forwarded");
    let analysis = snapshot.analyze_ir(forwarded, 128).unwrap();
    let call = &analysis.frame.call_sites[0];
    assert!(call.closed_integer_leaf);
    assert_eq!(call.arguments[0].minimum_object_size, Some(8));
    assert!(!call.arguments[0].relocatable_pointer);
    let view = render_native(&snapshot, forwarded, 128, Renderer::C);
    assert_eq!(view.dialect, Some(Dialect::C), "{}", view.source);
    let symbol = &view.ast.as_ref().unwrap().signature.name;
    let target = call.target_rva;
    rebuilt.push_str(&format!(
        r#"
uint32_t aletheia_call_{target:x}(void *arg) {{
    return projected_read_at_limit((uint64_t)arg);
}}
#define {symbol} projected_forwarded
{}
#undef {symbol}
__declspec(dllexport) uint32_t func_1000(uint32_t arg) {{
    static uint32_t child[0x1bec / 4];
    child[0x0ffc / 4] = arg ^ 0x12345678u;
    child[0x1000 / 4] = arg ^ 0x89abcdefu;
    child[0x1be8 / 4] = arg ^ 0xfedcba98u;
    uint64_t pointer = (uint64_t)child;
    uint64_t root = (uint64_t)&pointer;
    switch (arg & 3) {{
        case 0: return projected_read_before_limit(root);
        case 1: return projected_read_at_limit(root);
        case 2: return projected_read_large_after_call(root);
        default: return projected_forwarded(root);
    }}
}}
"#,
        view.source
    ));
    let masks = [0x1234_5678, 0x89ab_cdef, 0xfedc_ba98, 0x89ab_cdef];
    let cases: Vec<_> = (0..256u32)
        .map(|arg| ([arg], arg ^ masks[(arg & 3) as usize]))
        .collect();
    assert_win64_c_export_returns(&rebuilt, &cases);
}

#[test]
#[ignore = "requires the MSVC x64 assembler, linker, and Windows Python"]
fn win64_recovers_strings_from_nested_decoder_helpers_and_later_calls() {
    use aletheia_core::cancellation::Cancellation;
    use aletheia_core::ir::simplify::Options;

    const EXPORTS: &[&str] = &[
        "observe_helper_strings",
        "stop_at_indirect",
        "stop_at_bad_return",
    ];
    let fixture = build_masm_fixture("ir_string_helpers", EXPORTS, &new_scratch());
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
    let entries = snapshot
        .function_catalog
        .candidates
        .iter()
        .filter(|entry| entry.sources.contains(&FunctionSource::Export))
        .map(|entry| u64::from(entry.rva))
        .collect::<Vec<_>>();
    let [complete, indirect, bad_return] = entries.as_slice() else {
        panic!("expected three export entries")
    };
    let get = |entry| {
        snapshot
            .decompile_with_simplifications(
                entry,
                120,
                Options {
                    strings: true,
                    ..Options::default()
                },
                Cancellation::NEVER,
            )
            .unwrap()
            .string_recovery
            .unwrap()
    };
    let report = get(*complete);
    assert!(
        report.strings.is_empty() && report.skipped.is_none() && report.stopped.is_none(),
        "{report:?}"
    );
    let visits = &report.additional_calls;
    assert_eq!(visits.len(), 4, "{report:?}");
    let root = snapshot.lift_ir(*complete, 120).unwrap();
    for (&entry, &name) in entries.iter().zip(EXPORTS) {
        assert_seeded_ast_validation(&snapshot, entry, name);
    }
    assert_ne!(visits[0].function_va, root.entry_va); // Intermediate helper calls its decoder.
    assert!(visits[0].strings.is_empty());
    let observed = visits[1..]
        .iter()
        .map(|visit| {
            assert_eq!(visit.function_va, root.entry_va);
            let [string] = visit.strings.as_slice() else {
                panic!("{visit:?}")
            };
            assert_eq!(string.argument, 1);
            assert!(string.writes.iter().all(|write| {
                let entry = string.helper_writes[&write.va];
                entry != root.entry_va
                    && snapshot
                        .lift_ir(entry, 120)
                        .unwrap()
                        .instructions
                        .iter()
                        .any(|i| i.source == *write)
            }));
            string.text.as_str()
        })
        .collect::<Vec<_>>();
    assert_eq!(observed, ["Builder", "Builder", "Next"]);
    assert_ne!(visits[1].call, visits[3].call);
    assert!(report.call.is_some());
    let view = snapshot
        .decompile_with_renderer(
            *complete,
            120,
            Options {
                strings: true,
                ..Options::default()
            },
            Renderer::Ast,
            Cancellation::NEVER,
        )
        .unwrap();
    assert_eq!(view.string_recovery.as_ref(), Some(&report));
    let ast = view.ast.as_ref().unwrap();
    for visit in &visits[1..] {
        let string = &visit.strings[0];
        let link = view
            .tokens
            .iter()
            .find(|token| {
                token.target_va == Some(string.writes[0].va)
                    && token.expr.is_some_and(|id| {
                        matches!(ast.exprs[id.0 as usize].kind, ast::ExprKind::Intrinsic {
                    native: Some(ast::NativeIntrinsic::Call { source, .. }), ..
                } if source == visit.call)
                    })
            })
            .unwrap_or_else(|| panic!("missing call annotation for {visit:?}\n{}", view.source));
        assert!(view.source[link.start..link.start + link.len].contains(&string.text));
    }

    const REFERENCE: &str = r#"
import ctypes, sys
observe = ctypes.WinDLL(sys.argv[1]).observe_helper_strings
observe.argtypes = ()
observe.restype = ctypes.c_uint32
print(observe())
"#;
    let native = checked_output(
        Command::new(env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into()))
            .args(["-I", "-c", REFERENCE])
            .arg(&fixture),
    );
    let checksum = [observed[0], observed[2]]
        .into_iter()
        .flat_map(str::bytes)
        .map(u32::from)
        .sum::<u32>();
    assert_eq!(
        std::str::from_utf8(&native.stdout)
            .unwrap()
            .trim()
            .parse::<u32>()
            .unwrap(),
        checksum
    );

    for entry in [*indirect, *bad_return] {
        let report = get(entry);
        let [before_decode, last] = report.additional_calls.as_slice() else {
            panic!("{report:?}")
        };
        assert!(before_decode.strings.is_empty());
        assert_eq!(last.strings[0].text, "Builder");
        assert_eq!(
            report
                .stopped
                .as_deref()
                .is_some_and(|error| error.contains("caller frame")),
            entry == *bad_return
        );
    }
    println!(
        "Recovered two consuming call sites through nested decoder helpers; native checksum {checksum}"
    );
}

const DIVISION_REFERENCE: &str = r#"
import ctypes, json, sys
dll, name, width, request = sys.argv[1:]
width = int(width)
fixture = ctypes.WinDLL(dll)
signed = name.startswith('signed_')
integer = getattr(ctypes, f"c_{'int' if signed else 'uint'}{width}")
divide = getattr(fixture, name)
divide.argtypes = (integer,) * (2 if signed else 3) + (ctypes.POINTER(integer),)
divide.restype = getattr(ctypes, f"c_{'int' if signed else 'uint'}{max(width, 32)}")
normal = json.loads(request)
faults = [[7, 0], [-(1 << (width - 1)), -1]] if signed else [[7, 1, 0], [7, 2, 2], [7, 3, 2]]
sentinel = 77
output = []
for index, values in enumerate(normal + faults):
    remainder = integer(sentinel)
    if index < len(normal):
        quotient = divide(*values, ctypes.byref(remainder))
        output.append([quotient, remainder.value, None])
        continue
    expected = 'integer divide by zero' if values[-1] == 0 else 'integer overflow'
    try:
        divide(*values, ctypes.byref(remainder))
    except OSError as error:
        if str(error) != 'exception: ' + expected:
            raise
        # The W32 forms spill the divisor to this same pointer before DIV.
        assert remainder.value == (values[-1] if width == 32 else sentinel), (name, values, remainder.value)
        output.append([None, remainder.value, expected])
    else:
        raise AssertionError((name, values, 'divide completed'))
print(json.dumps(output))
"#;

fn assemble_runtime_fixture(stem: &str, assembly: &str) -> msvc::ScratchDir {
    let scratch = msvc::new_scratch();
    let source = format!("{stem}.asm");
    fs::write(scratch.join(&source), assembly).unwrap();
    checked_output(
        Command::new(msvc_x64_cl().with_file_name("ml64.exe"))
            .current_dir(&scratch)
            .env_remove("ML")
            .args(["/nologo", "/c"])
            .arg(format!("/Fo{stem}.obj"))
            .arg(&source),
    );
    scratch
}

fn build_vector_float_replays(scratch: &Path, c_units: &[String]) -> [(&'static str, PathBuf); 2] {
    let vector_memory = assemble_runtime_fixture("vector_memory", c_runtime::VECTOR_MEMORY_X64);
    let vector_float = assemble_runtime_fixture("vector_float", c_runtime::VECTOR_FLOAT_X64);
    let unit = format!(
        "{}\n{}\n{}",
        c_runtime::VECTOR_MEMORY_HOOKS,
        c_runtime::VECTOR_FLOAT_HOOKS,
        c_units.join("\n"),
    );
    let source = scratch.join("avx_rendered.c");
    fs::write(&source, c_runtime::direct_memory_unit(&unit)).unwrap();
    let compiler = msvc_x64_cl();
    ["/Od", "/O2"].map(|level| {
        let rebuilt = msvc::build_fixture(
            &compiler,
            &source,
            &new_scratch(),
            level,
            false,
            &[
                vector_memory.join("vector_memory.obj"),
                vector_float.join("vector_float.obj"),
            ],
            &["/std:c17", "/we4013"],
        )
        .unwrap();
        (level, rebuilt)
    })
}

struct LegacyScalarReplay {
    name: &'static str,
    request: Option<String>,
    cases: usize,
    output: Vec<u8>,
}

fn compare_legacy_scalar_replays(
    scratch: &Path,
    python: &std::ffi::OsStr,
    observe: &str,
    c_units: &[String],
    replays: &[LegacyScalarReplay],
) {
    assert_eq!(c_units.len(), replays.len());
    for (level, rebuilt) in build_vector_float_replays(scratch, c_units) {
        for replay in replays {
            let report = checked_output(
                Command::new(python)
                    .args(["-I", "-c", observe])
                    .arg(&rebuilt)
                    .arg(replay.name)
                    .args(replay.request.iter()),
            );
            assert!(
                report.stdout == replay.output,
                "{} at {level} differs from the native records",
                replay.name
            );
            println!(
                "{} at {level}: {} recompiled scalar C comparisons",
                replay.name, replay.cases
            );
        }
    }
}

fn assert_vector_records(
    actual: &std::collections::BTreeMap<String, Vec<Vec<u8>>>,
    native: &std::collections::BTreeMap<String, Vec<Vec<u8>>>,
    level: &str,
) {
    assert_eq!(actual.len(), native.len());
    for (name, expected) in native {
        let records = &actual[name];
        assert_eq!(records.len(), expected.len(), "{name} at {level}");
        for (index, (actual, expected)) in records.iter().zip(expected).enumerate() {
            assert_eq!(actual, expected, "{name} at {level}, case {index}");
        }
    }
}

struct VectorReplay {
    name: String,
    request: String,
    observed: Vec<Vec<u8>>,
}

fn compare_scalar_vector_replays(
    scratch: &Path,
    c_units: &[String],
    replays: &[VectorReplay],
    observe: impl Fn(&Path, &str, &str) -> Vec<Vec<u8>>,
) {
    for (level, rebuilt) in build_vector_float_replays(scratch, c_units) {
        for replay in replays {
            let actual = observe(&rebuilt, &replay.name, &replay.request);
            assert_eq!(
                actual.len(),
                replay.observed.len(),
                "{} at {level}",
                replay.name
            );
            for (index, (actual, expected)) in actual.iter().zip(&replay.observed).enumerate() {
                assert_eq!(actual, expected, "{} at {level}, case {index}", replay.name);
            }
        }
        println!(
            "{} scalar exports at {level}: {} recompiled C comparisons",
            replays.len(),
            replays
                .iter()
                .map(|replay| replay.observed.len())
                .sum::<usize>()
        );
    }
}

fn check_vector_fixture_c<T: std::fmt::Debug + PartialEq>(
    snapshot: &AnalysisSnapshot,
    entry: u64,
    name: &str,
    runtime: &msvc::ScratchDir,
    native: &[T],
    observe: impl Fn(&Path) -> Vec<T>,
) {
    let unit = format!(
        "{}\n{}",
        c_runtime::VECTOR_MEMORY_HOOKS,
        rendered_fixture_unit(snapshot, entry, name)
    );
    check_linked_c_fixture_unit(
        name,
        &unit,
        &[runtime.join("vector_memory.obj")],
        native,
        observe,
    );
}

fn replay_division_c<T: serde::de::DeserializeOwned + Copy + std::fmt::Debug + PartialEq>(
    snapshot: &AnalysisSnapshot,
    entry: u64,
    fixture: &Path,
    name: &str,
    width: Width,
    vectors: &impl serde::Serialize,
    runtime: &msvc::ScratchDir,
) -> Vec<(T, T)> {
    type Observation<T> = (Option<T>, T, Option<String>);
    let python = env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into());
    let bits = width.bits().to_string();
    let request = serde_json::to_string(vectors).unwrap();
    let observe = |dll: &Path| -> Vec<Observation<T>> {
        let output = checked_output(
            Command::new(&python)
                .args(["-I", "-c", DIVISION_REFERENCE])
                .arg(dll)
                .args([name, &bits, &request]),
        );
        serde_json::from_slice(&output.stdout).unwrap()
    };
    let native = observe(fixture);
    let unit = rendered_fixture_unit(snapshot, entry, name);
    check_linked_c_fixture_unit(
        name,
        &unit,
        &[runtime.join("divide_error.obj")],
        &native,
        observe,
    );
    native
        .into_iter()
        .filter_map(|(quotient, remainder, _)| Some((quotient?, remainder)))
        .collect()
}

#[test]
#[ignore = "requires the MSVC x64 assembler, linker, and Windows Python"]
fn win64_signed_division_matches_masm_at_all_operand_widths() {
    const EXPORTS: &[&str] = &[
        "signed_div8",
        "signed_div16",
        "signed_div32",
        "signed_div64",
    ];
    let fixture = build_masm_fixture("ir_signed_division", EXPORTS, &new_scratch());
    let runtime = assemble_runtime_fixture("divide_error", c_runtime::DIVIDE_ERROR_X64);
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
    let widths = [Width::W8, Width::W16, Width::W32, Width::W64];
    let inputs = |width: Width| {
        let bits = width.bits();
        let min = i64::MIN >> (64 - bits);
        let max = i64::MAX >> (64 - bits);
        let lhs = [min, min + 1, -7, -1, 0, 1, 7, max - 1, max];
        let rhs = [min, -31, -7, -3, -1, 1, 2, 3, 7, 31, max];
        let mut values: Vec<_> = lhs
            .into_iter()
            .flat_map(|a| {
                rhs.into_iter()
                    .filter(move |&b| a != min || b != -1)
                    .map(move |b| (a, b))
            })
            .collect();
        let sign = |value: u64| ((value << (64 - bits)) as i64) >> (64 - bits);
        values.extend(
            (0_u64..256)
                .map(|value| {
                    (
                        sign(value.wrapping_mul(0x9e37_79b9_7f4a_7c15)),
                        sign(value.wrapping_mul(0xd05d_472b_a026_3b57)),
                    )
                })
                .filter(|&(a, b)| b != 0 && (a != min || b != -1)),
        );
        values
    };
    let entries: Vec<_> = snapshot
        .function_catalog
        .candidates
        .iter()
        .filter(|candidate| candidate.sources.contains(&FunctionSource::Export))
        .collect();
    assert_eq!(entries.len(), EXPORTS.len());
    for ((name, width), entry) in EXPORTS.iter().zip(widths).zip(entries) {
        let address = u64::from(entry.rva);
        let vectors = inputs(width);
        let native: Vec<(i64, i64)> = replay_division_c(
            &snapshot, address, &fixture, name, width, &vectors, &runtime,
        );
        let ir = snapshot.lift_ir(address, 32).unwrap();
        let evidence = snapshot
            .decompile_with_renderer(
                address,
                32,
                Default::default(),
                Renderer::Ast,
                aletheia_core::cancellation::Cancellation::NEVER,
            )
            .unwrap();
        let ast = evidence.ast.as_ref().unwrap();
        let code = snapshot.decompile(address, 32).unwrap();
        assert!(code.source.contains(&format!("idiv{}(", width.bits())));
        assert_eq!(native.len(), vectors.len());
        for (&(a, b), &(quotient, remainder)) in vectors.iter().zip(&native) {
            assert_eq!((quotient, remainder), (a / b, a % b));
            let state = || {
                let mut machine = Machine::default().with_memory_write_trace();
                machine.set_register(Gpr::Rcx, a as u64);
                machine.set_register(Gpr::Rdx, b as u64);
                machine.set_register(Gpr::R8, 0x5000);
                machine.set_register(Gpr::Rsp, 0x4000);
                machine.map_memory(0x5000, vec![0; 8], true).unwrap();
                machine
                    .map_memory(0x4000, 0x8000u64.to_le_bytes().to_vec(), false)
                    .unwrap();
                machine
            };
            let result = state().run(&ir, 32).unwrap();
            let interpreted = aletheia_core::decompile::eval::run(
                ast,
                state(),
                256,
                aletheia_core::cancellation::Cancellation::NEVER,
            )
            .unwrap_or_else(|error| panic!("AST: {error}\n{}", evidence.source));
            assert_same_integer_state(&interpreted, &result);
            assert_eq!(
                result.machine.register(Gpr::Rax) & width.mask(),
                quotient as u64 & width.mask()
            );
            assert_eq!(
                result.machine.read_memory(0x5000, width).unwrap(),
                remainder as u64 & width.mask()
            );
            assert_eq!(result.machine.flags, Default::default());
        }
        println!(
            "{} native signed quotient and remainder pairs at width {}",
            native.len(),
            width.bits()
        );
    }
}

#[test]
#[ignore = "requires the MSVC x64 assembler, linker, and Windows Python"]
fn win64_unsigned_division_matches_masm_at_all_operand_widths() {
    use aletheia_core::cancellation::Cancellation;
    use aletheia_core::ir::Location;

    const EXPORTS: &[&str] = &[
        "unsigned_div8",
        "unsigned_div16",
        "unsigned_div32",
        "unsigned_div64",
    ];
    let fixture = build_masm_fixture("ir_unsigned_division", EXPORTS, &new_scratch());
    let runtime = assemble_runtime_fixture("divide_error", c_runtime::DIVIDE_ERROR_X64);
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
    let exports = snapshot
        .pe_metadata(Cancellation::NEVER)
        .unwrap()
        .exports
        .unwrap();

    for (&name, width) in EXPORTS
        .iter()
        .zip([Width::W8, Width::W16, Width::W32, Width::W64])
    {
        let mask = width.mask();
        let bits = width.bits();
        let mut vectors = vec![
            (0, 0, 1),
            (0, 1, 2),
            (mask, 1, 3),
            (mask, mask - 1, mask),
            (mask, mask >> 1, (mask >> 1) + 1),
            (mask, 0, 1),
        ];
        vectors.extend((0_u64..128).map(|value| {
            let divisor = (value.wrapping_mul(0x9e37_79b9_7f4a_7c15) & mask).max(1);
            let low = value.wrapping_mul(0xd05d_472b_a026_3b57) & mask;
            let high = value.wrapping_mul(0xa076_1d64_78bd_642f) % divisor;
            (low, high, divisor)
        }));
        let entry = exports
            .entries
            .iter()
            .find(|entry| entry.names.iter().any(|export| export.text == name))
            .unwrap();
        let address = u64::from(entry.target_rva);
        let native: Vec<(u64, u64)> = replay_division_c(
            &snapshot, address, &fixture, name, width, &vectors, &runtime,
        );
        assert_eq!(native.len(), vectors.len());
        let ir = snapshot.lift_ir(address, 32).unwrap();
        let instruction = ir
            .instructions
            .iter()
            .find(|instruction| matches!(instruction.operation, Operation::UnsignedDivide { .. }))
            .unwrap();
        let Operation::UnsignedDivide { divisor } = instruction.operation else {
            unreachable!()
        };
        assert_eq!(divisor.width(), width);
        assert_eq!(
            matches!(divisor, Location::Memory { .. }),
            width == Width::W32
        );
        let evidence = snapshot
            .decompile_with_renderer(
                address,
                32,
                Default::default(),
                Renderer::Ast,
                aletheia_core::cancellation::Cancellation::NEVER,
            )
            .unwrap();
        let ast = evidence.ast.as_ref().unwrap();
        let code = snapshot.decompile(address, 32).unwrap();
        let source = code
            .source_locations
            .iter()
            .find(|source| source.address == instruction.source.va)
            .unwrap();
        let line = code.source.lines().nth(source.line - 1).unwrap();
        assert!(
            line.trim_start().starts_with(&format!("div{bits}(")),
            "{line}"
        );

        for (&(low, high, divisor), &(quotient, remainder)) in vectors.iter().zip(&native) {
            let dividend = (u128::from(high) << bits) | u128::from(low);
            assert_eq!(
                u128::from(quotient) * u128::from(divisor) + u128::from(remainder),
                dividend
            );
            assert!(remainder < divisor);
            let state = || {
                let mut machine = Machine::default().with_memory_write_trace();
                machine.set_register(Gpr::Rcx, low);
                machine.set_register(Gpr::Rdx, high);
                machine.set_register(Gpr::R8, divisor);
                machine.set_register(Gpr::R9, 0x5000);
                machine.set_register(Gpr::Rsp, 0x4000);
                machine.map_memory(0x5000, vec![0; 8], true).unwrap();
                machine
                    .map_memory(0x4000, 0x8000_u64.to_le_bytes().to_vec(), false)
                    .unwrap();
                machine
            };
            let result = state().run(&ir, 32).unwrap();
            let interpreted = aletheia_core::decompile::eval::run(
                ast,
                state(),
                256,
                aletheia_core::cancellation::Cancellation::NEVER,
            )
            .unwrap_or_else(|error| panic!("AST: {error}\n{}", evidence.source));
            assert_same_integer_state(&interpreted, &result);
            assert_eq!(result.machine.register(Gpr::Rax) & mask, quotient);
            assert_eq!(
                result.machine.read_memory(0x5000, width).unwrap(),
                remainder
            );
        }
        println!(
            "{} native unsigned quotient and remainder pairs at width {bits}",
            native.len()
        );
    }
}

#[test]
#[ignore = "requires the MSVC x64 assembler, linker, and Windows Python"]
fn win64_c_preview_recompiles_wide_products() {
    const NAMES: &[&str] = &[
        "preview_u8",
        "preview_u16",
        "preview_u32",
        "preview_u64",
        "preview_s8",
        "preview_s16",
        "preview_s32",
        "preview_s64",
        "preview_mem32",
    ];
    const COMPARE: &str = r#"
import ctypes as c, json, sys
original, rebuilt = (c.WinDLL(path) for path in sys.argv[1:3])
def observe(dll, name, a, b):
    fn = getattr(dll, name)
    args = [c.c_uint64(a), c.c_uint64(b)]
    output = (c.c_uint64 * 2)(b, 0)
    args.append(c.byref(output))
    if name.endswith('_mem32'):
        args.append(c.byref(output))
    fn.restype = None
    fn(*args)
    return list(output)
count = 0
for name in json.loads(sys.argv[3]):
    for a, b in json.loads(sys.argv[4]):
        want = observe(original, name, a, b)
        got = observe(rebuilt, 'rebuilt_' + name, a, b)
        assert want == got, (name, a, b, want, got)
        count += 1
print(count)
"#;
    let scratch = new_scratch();
    let fixture = build_masm_fixture("ir_wide_multiply", NAMES, &scratch);
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
    let mut c = c_runtime::direct_memory_unit("");
    for &name in NAMES {
        let rva = ast_lifts::export_rva(&snapshot, name);
        let view = render_native(&snapshot, rva, 64, Renderer::C);
        assert_eq!(view.dialect, Some(Dialect::C), "{name}\n{}", view.source);
        assert!(!view.source.contains("wide_multiply_overflow"), "{name}");
        if name == "preview_mem32" {
            let calls = view.source.matches("load_u32(").count();
            assert_eq!(
                calls, 2,
                "one declaration and one factor read\n{}",
                view.source
            );
        }
        let name_in_c = &view.ast.as_ref().unwrap().signature.name;
        c.push_str("__declspec(dllexport) ");
        c.push_str(&view.source.replacen(
            &format!(" {name_in_c}("),
            &format!(" rebuilt_{name}("),
            1,
        ));
    }
    let source = scratch.join("wide_products.c");
    fs::write(&source, c).unwrap();
    let values = [
        0,
        1,
        0x80,
        0xff,
        0x8000,
        0xffff,
        0x8000_0000,
        0xffff_ffff,
        0x8000_0000_0000_0000,
        0x7fff_ffff_ffff_ffff,
        u64::MAX,
    ];
    let inputs: Vec<_> = values
        .into_iter()
        .flat_map(|a| values.map(|b| [a, b]))
        .chain((0_u64..64).map(|seed| {
            [
                seed.wrapping_mul(0x9e37_79b9_7f4a_7c15),
                seed.wrapping_mul(0xd05d_472b_a026_3b57),
            ]
        }))
        .collect();
    let python = env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into());
    for optimization in ["/Od", "/O2"] {
        let out = scratch.join(&optimization[1..]);
        fs::create_dir(&out).unwrap();
        let rebuilt = build_fixture(
            &msvc_x64_cl(),
            &source,
            &out,
            optimization,
            false,
            &[],
            &["/WX", "/we4700"],
        );
        let compared = checked_output(
            Command::new(&python)
                .args(["-I", "-c", COMPARE])
                .arg(&fixture)
                .arg(rebuilt)
                .arg(serde_json::to_string(NAMES).unwrap())
                .arg(serde_json::to_string(&inputs).unwrap()),
        );
        let cases = String::from_utf8(compared.stdout).unwrap();
        assert_eq!(
            cases.trim().parse::<usize>().unwrap(),
            NAMES.len() * inputs.len()
        );
        println!("{optimization}: {} wide products", cases.trim());
    }
}

#[test]
#[ignore = "requires the MSVC x64 assembler, linker, and Windows Python"]
fn win64_wide_multiplication_matches_masm() {
    use aletheia_core::cancellation::Cancellation;
    use aletheia_core::ir::Location;
    use aletheia_core::ir::evaluate::Flags;

    const EXPORTS: &[&str] = &[
        "mul_u8", "mul_u16", "mul_u32", "mul_u64", "mul_s8", "mul_s16", "mul_s32", "mul_s64",
    ];
    const REFERENCE: &str = r#"
import ctypes, json, sys
dll, name, width, pairs = sys.argv[1:]
fixture = ctypes.WinDLL(dll)
multiply = getattr(fixture, name)
multiply.argtypes = (ctypes.c_uint64, ctypes.c_uint64, ctypes.POINTER(ctypes.c_ubyte))
multiply.restype = getattr(ctypes, f'c_uint{max(32, int(width))}')
observed = []
for left, right in json.loads(pairs):
    output = (ctypes.c_ubyte * 24)(*[0x5a] * 24)
    low = multiply(left, right, output)
    observed.append([low, list(output)])
print(json.dumps(observed))
"#;
    let fixture = build_masm_fixture("ir_wide_multiply", EXPORTS, &new_scratch());
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
    let exports = snapshot
        .pe_metadata(Cancellation::NEVER)
        .unwrap()
        .exports
        .unwrap();
    let widths = [Width::W8, Width::W16, Width::W32, Width::W64];
    for (index, (&name, width)) in EXPORTS.iter().zip(widths.into_iter().cycle()).enumerate() {
        let signed = index >= widths.len();
        let bits = width.bits();
        let mask = width.mask();
        let sign_bit = (mask >> 1) + 1;
        let mut pairs = vec![
            (0, mask),
            (1, 1),
            (mask, 2),
            (mask, mask),
            (sign_bit, 1),
            (sign_bit, mask),
            (sign_bit, sign_bit),
            (sign_bit - 1, 2),
        ];
        pairs.extend((0_u64..64).map(|value| {
            (
                value.wrapping_mul(0x9e37_79b9_7f4a_7c15) & mask,
                value.wrapping_mul(0xd05d_472b_a026_3b57) & mask,
            )
        }));
        let python = env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into());
        let bits_text = bits.to_string();
        let request = serde_json::to_string(&pairs).unwrap();
        let observe = |dll: &Path| -> Vec<(u64, [u8; 24])> {
            let observed = checked_output(
                Command::new(&python)
                    .args(["-I", "-c", REFERENCE])
                    .arg(dll)
                    .args([name, &bits_text, &request]),
            );
            serde_json::from_slice(&observed.stdout).unwrap()
        };
        let native = observe(&fixture);
        assert_eq!(native.len(), pairs.len());
        let entry = exports
            .entries
            .iter()
            .find(|entry| entry.names.iter().any(|export| export.text == name))
            .unwrap();
        let rva = u64::from(entry.target_rva);
        let ir = snapshot.lift_ir(rva, 32).unwrap();
        let unit = rendered_fixture_unit(&snapshot, rva, name);
        assert!(unit.contains("if (wide_multiply_overflow)"), "{unit}");
        check_c_fixture_unit(name, &unit, &native, observe);
        let effect = ir
            .instructions
            .iter()
            .find(|instruction| matches!(instruction.operation, Operation::WideMultiply { .. }))
            .unwrap();
        let Operation::WideMultiply {
            factor,
            signed: actual_signed,
        } = effect.operation
        else {
            unreachable!()
        };
        assert_eq!(actual_signed, signed);
        assert_eq!(factor.width(), width);
        assert_eq!(
            matches!(factor, Location::Memory { .. }),
            width == Width::W32
        );
        let evidence = snapshot
            .decompile_with_renderer(
                rva,
                32,
                Default::default(),
                Renderer::Ast,
                aletheia_core::cancellation::Cancellation::NEVER,
            )
            .unwrap();
        let ast = evidence.ast.as_ref().unwrap();
        let code = snapshot.decompile(rva, 32).unwrap();
        let location = code
            .source_locations
            .iter()
            .find(|location| location.address == effect.source.va)
            .unwrap();
        let statement = code
            .source
            .lines()
            .nth(location.line - 1)
            .unwrap()
            .trim_start();
        let mnemonic = if signed { "imul" } else { "mul" };
        assert!(
            statement.starts_with(&format!("{mnemonic}_wide{bits}(")),
            "{statement}"
        );

        for (&(left, right), &(low, bytes)) in pairs.iter().zip(&native) {
            let high = u64::from_le_bytes(bytes[..8].try_into().unwrap()) & mask;
            let (carry, overflow) = (bytes[8], bytes[9]);
            assert!(carry <= 1 && overflow <= 1);
            let state = || {
                let mut machine = Machine::default().with_memory_write_trace();
                machine.set_register(Gpr::Rcx, left);
                machine.set_register(Gpr::Rdx, right);
                machine.set_register(Gpr::R8, 0x5000);
                machine.set_register(Gpr::Rsp, 0x4000);
                machine.map_memory(0x5000, vec![0x5a; 24], true).unwrap();
                machine
                    .map_memory(0x4000, 0x8000_u64.to_le_bytes().to_vec(), false)
                    .unwrap();
                machine
            };
            let result = state().run(&ir, 32).unwrap();
            let interpreted = aletheia_core::decompile::eval::run(
                ast,
                state(),
                256,
                aletheia_core::cancellation::Cancellation::NEVER,
            )
            .unwrap_or_else(|error| panic!("AST: {error}\n{}", evidence.source));
            assert_same_integer_state(&interpreted, &result);
            assert_eq!(result.machine.register(Gpr::Rax) & mask, low);
            assert_eq!(result.machine.read_memory(0x5000, width).unwrap(), high);
            assert_eq!(
                result.machine.read_memory(0x5010, Width::W64).unwrap(),
                right
            );
            assert_eq!(
                result.machine.read_memory(0x5008, Width::W8).unwrap(),
                u64::from(carry)
            );
            assert_eq!(
                result.machine.read_memory(0x5009, Width::W8).unwrap(),
                u64::from(overflow)
            );
            assert_eq!(
                result.machine.flags,
                Flags {
                    carry: Some(carry != 0),
                    overflow: Some(overflow != 0),
                    ..Flags::default()
                }
            );
        }
        println!(
            "{name} matched {} native products and flag pairs",
            native.len()
        );
    }
}

#[test]
#[ignore = "requires the MSVC x64 compiler and linker"]
fn win64_hash_loop_annotations_require_the_complete_recurrence() {
    use aletheia_core::cancellation::Cancellation;
    use aletheia_core::decompile::HashAlgorithm;

    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let positives = [
        (
            "fnv1a32",
            HashAlgorithm::Fnv1a,
            Width::W32,
            "0x811c9dc5",
            "0x1000193",
        ),
        (
            "fnv1a64",
            HashAlgorithm::Fnv1a,
            Width::W64,
            "0xcbf29ce484222325",
            "0x100000001b3",
        ),
        (
            "fnv1_32",
            HashAlgorithm::Fnv1,
            Width::W32,
            "0x811c9dc5",
            "0x1000193",
        ),
        ("djb2", HashAlgorithm::Djb2, Width::W32, "0x1505", "0x21"),
    ];
    let negatives = [
        "wrong_prime",
        "wrong_seed",
        "signed_input",
        "wrong_djb2_factor",
    ];
    for optimization in ["/O1", "/O2"] {
        let scratch = new_scratch();
        let dll = build_fixture(
            &msvc_x64_cl(),
            &fixtures.join("ast_idioms.c"),
            &scratch,
            optimization,
            false,
            &[],
            &[],
        );
        let snapshot = AnalysisSnapshot::from_bytes(fs::read(&dll).unwrap());
        let metadata = snapshot.pe_metadata(Cancellation::NEVER).unwrap();
        let exports = metadata.exports.unwrap();
        let entry = |name: &str| {
            let exported = exports
                .entries
                .iter()
                .find(|item| item.names.iter().any(|name_ref| name_ref.text == name))
                .unwrap_or_else(|| panic!("missing fixture export {name}"));
            u64::from(exported.target_rva)
        };
        for (name, algorithm, width, seed, factor) in positives {
            let evidence = render_native(&snapshot, entry(name), 64, Renderer::Ast);
            let c = render_native(&snapshot, entry(name), 64, Renderer::C);
            assert_eq!(c.dialect, Some(Dialect::C), "{optimization} {name}");
            let [report] = evidence.hash_loops.as_slice() else {
                panic!("{optimization} {name}: {:?}", evidence.hash_loops);
            };
            assert_eq!(evidence.hash_loops, c.hash_loops, "{optimization} {name}");
            assert_eq!((report.algorithm, report.width), (algorithm, width));
            assert_eq!(
                (
                    report.seed.value_hex.as_str(),
                    report.multiplier.value_hex.as_str()
                ),
                (seed, factor)
            );
            let json = serde_json::to_value(report).unwrap();
            assert_eq!(json["seed"]["value_hex"], seed);
            for va in [
                report.seed.va,
                report.multiplier.va,
                report.byte_load_va,
                report.mix_va,
                report.multiply_va,
                report.back_edge_va,
            ] {
                assert!(
                    evidence
                        .source_locations
                        .iter()
                        .any(|location| location.address == va),
                    "{optimization} {name}: no source anchor for {va:#x}"
                );
            }
        }
        for name in negatives {
            let view = render_native(&snapshot, entry(name), 64, Renderer::Ast);
            assert!(view.ast.is_some(), "{optimization} {name}");
            assert!(view.hash_loops.is_empty(), "{optimization} {name}");
            assert!(
                serde_json::to_value(&view)
                    .unwrap()
                    .get("hash_loops")
                    .is_none()
            );
        }
    }
}

#[test]
#[ignore = "requires the MSVC x64 compiler and linker"]
fn win64_crc_annotations_prove_all_eight_bit_steps() {
    use aletheia_core::cancellation::Cancellation;
    use aletheia_core::decompile::CrcKind;

    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ast_crc.c");
    for optimization in ["/O1", "/O2"] {
        let dll = build_fixture(
            &msvc_x64_cl(),
            &source,
            &new_scratch(),
            optimization,
            false,
            &[],
            &[],
        );
        let snapshot = AnalysisSnapshot::from_bytes(fs::read(&dll).unwrap());
        let metadata = snapshot.pe_metadata(Cancellation::NEVER).unwrap();
        let exports = metadata.exports.unwrap();
        let entry = |name: &str| {
            let exported = exports
                .entries
                .iter()
                .find(|item| item.names.iter().any(|export| export.text == name))
                .unwrap_or_else(|| panic!("missing fixture export {name}"));
            u64::from(exported.target_rva)
        };
        for (name, kind, polynomial) in [
            ("reflected_ieee", CrcKind::Ieee, "0xedb88320"),
            ("reflected_castagnoli", CrcKind::Castagnoli, "0x82f63b78"),
        ] {
            let view = render_native(&snapshot, entry(name), 128, Renderer::Ast);
            let c = render_native(&snapshot, entry(name), 128, Renderer::C);
            let [report] = view.crc_loops.as_slice() else {
                panic!("{optimization} {name}: {}", view.source);
            };
            assert_eq!(view.crc_loops, c.crc_loops);
            assert_eq!(report.kind, kind);
            assert_eq!(report.polynomial_hex, polynomial);
            assert_eq!(report.seed.value_hex, "0xffffffff");
            assert_eq!(
                report.polynomial_sites.len(),
                if optimization == "/O1" { 1 } else { 8 }
            );
            assert_eq!(report.bit_loop.is_some(), optimization == "/O1");
            let mut sites = vec![
                report.seed.va,
                report.byte_load_va,
                report.byte_mix_va,
                report.back_edge_va,
                report.final_invert_va,
            ];
            sites.extend(&report.polynomial_sites);
            if let Some(inner) = &report.bit_loop {
                assert_eq!(inner.iterations.value_hex, "0x8");
                sites.extend([inner.iterations.va, inner.back_edge_va]);
            }
            let ir = snapshot.lift_ir(entry(name), 128).unwrap();
            for va in sites {
                assert!(
                    ir.instructions.iter().any(|row| row.source.va == va),
                    "{optimization} {name}: no instruction at {va:#x}"
                );
            }
        }
        let negative = render_native(&snapshot, entry("altered_polynomial"), 128, Renderer::Ast);
        assert!(negative.ast.is_some());
        assert!(negative.crc_loops.is_empty());
        assert!(
            serde_json::to_value(&negative)
                .unwrap()
                .get("crc_loops")
                .is_none()
        );
    }
}

#[test]
#[ignore = "requires the MSVC x64 compiler and linker"]
fn win64_murmur_annotations_require_the_block_tails_and_finalizer() {
    use aletheia_core::cancellation::Cancellation;

    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ast_murmur.c");
    for optimization in ["/O1", "/O2"] {
        let dll = build_fixture(
            &msvc_x64_cl(),
            &source,
            &new_scratch(),
            optimization,
            false,
            &[],
            &[],
        );
        let snapshot = AnalysisSnapshot::from_bytes(fs::read(&dll).unwrap());
        let metadata = snapshot.pe_metadata(Cancellation::NEVER).unwrap();
        let exports = metadata.exports.unwrap();
        let entry = |name: &str| {
            let exported = exports
                .entries
                .iter()
                .find(|item| item.names.iter().any(|export| export.text == name))
                .unwrap_or_else(|| panic!("missing fixture export {name}"));
            u64::from(exported.target_rva)
        };
        let positive = entry("murmur3_32");
        let evidence = render_native(&snapshot, positive, 128, Renderer::Ast);
        let c = render_native(&snapshot, positive, 128, Renderer::C);
        let [report] = evidence.murmur_loops.as_slice() else {
            panic!("{optimization}: {}", evidence.source);
        };
        assert_eq!(evidence.murmur_loops, c.murmur_loops);
        assert_eq!(report.seed.value_hex, "0x0");
        assert_eq!(report.block_load_sites.len(), 4);
        assert_eq!(report.tail_load_sites.len(), 3);
        for value in ["0xcc9e2d51", "0x1b873593", "0x85ebca6b", "0xc2b2ae35"] {
            assert!(report.constants.iter().any(|item| item.value_hex == value));
        }
        let ir = snapshot.lift_ir(positive, 128).unwrap();
        let sites = report
            .block_load_sites
            .iter()
            .chain(&report.tail_load_sites)
            .copied()
            .chain(report.constants.iter().map(|item| item.va))
            .chain([
                report.seed.va,
                report.block_back_edge_va,
                report.tail_selector_va,
                report.finalizer_va,
            ]);
        for va in sites {
            assert!(
                ir.instructions.iter().any(|row| row.source.va == va),
                "{optimization}: no instruction at {va:#x}"
            );
        }
        for name in ["changed_factor", "changed_rotation"] {
            let negative = render_native(&snapshot, entry(name), 128, Renderer::Ast);
            assert!(negative.ast.is_some());
            assert!(negative.murmur_loops.is_empty(), "{optimization}: {name}");
            assert!(
                serde_json::to_value(&negative)
                    .unwrap()
                    .get("murmur_loops")
                    .is_none()
            );
        }
    }
}

#[test]
#[ignore = "requires the MSVC x64 compiler and linker"]
fn win64_memory_loop_annotations_prove_access_order_and_exit_values() {
    use aletheia_core::cancellation::Cancellation;
    use aletheia_core::decompile::{MemoryAccessKind as Access, MemoryLoopKind as Kind};

    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ast_memory_loops.c");
    for optimization in ["/O1", "/O2"] {
        let dll = build_fixture(
            &msvc_x64_cl(),
            &source,
            &new_scratch(),
            optimization,
            false,
            &[],
            &["/Oi-"],
        );
        let snapshot = AnalysisSnapshot::from_bytes(fs::read(&dll).unwrap());
        let metadata = snapshot.pe_metadata(Cancellation::NEVER).unwrap();
        let exports = metadata.exports.unwrap();
        let entry = |name: &str| {
            let exported = exports
                .entries
                .iter()
                .find(|item| item.names.iter().any(|export| export.text == name))
                .unwrap_or_else(|| panic!("missing fixture export {name}"));
            u64::from(exported.target_rva)
        };
        for (name, kind, expected) in [
            (
                "copy_bytes",
                Kind::ForwardByteCopy,
                &[Access::Read, Access::Write][..],
            ),
            ("fill_bytes", Kind::ByteFill, &[Access::Write][..]),
            ("string_length", Kind::NulLength, &[Access::Read][..]),
            (
                "compare_bytes",
                Kind::UnsignedByteCompare,
                &[Access::Read, Access::Read][..],
            ),
        ] {
            let evidence = render_native(&snapshot, entry(name), 128, Renderer::Ast);
            let c = render_native(&snapshot, entry(name), 128, Renderer::C);
            let [report] = evidence.memory_loops.as_slice() else {
                panic!("{optimization} {name}: {}", evidence.source);
            };
            assert_eq!(report.kind, kind);
            assert_eq!(evidence.memory_loops, c.memory_loops);
            assert!(
                report
                    .iteration_accesses
                    .iter()
                    .map(|site| site.kind)
                    .eq(expected.iter().copied())
            );
            assert_eq!(
                report.mismatch_va.is_some(),
                kind == Kind::UnsignedByteCompare
            );
            assert_eq!(
                report.entry_accesses.len(),
                usize::from(kind == Kind::NulLength)
            );
            let ir = snapshot.lift_ir(entry(name), 128).unwrap();
            let sites = report
                .iteration_accesses
                .iter()
                .chain(&report.entry_accesses)
                .map(|site| site.va)
                .chain([report.guard_va, report.back_edge_va])
                .chain(report.mismatch_va);
            for va in sites {
                assert!(
                    ir.instructions.iter().any(|row| row.source.va == va),
                    "{optimization} {name} {va:#x}"
                );
            }
        }
        for name in ["compare_signed", "string_length_twice"] {
            let negative = render_native(&snapshot, entry(name), 128, Renderer::Ast);
            assert!(negative.ast.is_some());
            assert!(negative.memory_loops.is_empty(), "{optimization}: {name}");
            assert!(
                serde_json::to_value(&negative)
                    .unwrap()
                    .get("memory_loops")
                    .is_none()
            );
        }
    }
}

#[test]
#[ignore = "requires the MSVC x64 compiler, linker, and Windows Python"]
fn win64_wide_multiplication_recovers_msvc_constant_division() {
    use aletheia_core::cancellation::Cancellation;

    const REFERENCE: &str = r#"
import ctypes, json, sys
dll, name, signed, inputs = sys.argv[1:]
fixture = ctypes.WinDLL(dll)
divide = getattr(fixture, name)
integer = ctypes.c_int64 if signed == 'true' else ctypes.c_uint64
divide.argtypes = (integer,)
divide.restype = integer
print(json.dumps([divide(value) & ((1 << 64) - 1) for value in json.loads(inputs)]))
"#;
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let mut values = vec![
        0,
        1,
        9,
        10,
        11,
        i64::MAX as u64,
        i64::MIN as u64,
        u64::MAX - 10,
        u64::MAX,
    ];
    values.extend((1_u64..64).map(|value| value.wrapping_mul(0x9e37_79b9_7f4a_7c15)));
    for (name, signed, remainder) in [
        ("divide_unsigned_by_ten", false, false),
        ("divide_signed_by_ten", true, false),
        ("remainder_unsigned_by_ten", false, true),
        ("remainder_signed_by_ten", true, true),
    ] {
        let source = fixtures.join(if remainder {
            "ir_constant_remainder.c"
        } else {
            "ir_constant_division.c"
        });
        let fixture = build(&msvc_x64_cl(), &source, &new_scratch(), "/O2");
        let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
        let exports = snapshot
            .pe_metadata(Cancellation::NEVER)
            .unwrap()
            .exports
            .unwrap();
        let entry = exports
            .entries
            .iter()
            .find(|entry| entry.names.iter().any(|export| export.text == name))
            .unwrap();
        let rva = u64::from(entry.target_rva);
        let ir = snapshot.lift_ir(rva, 32).unwrap();
        let ast = leaf_ast(&snapshot, &ir);
        let c = render_native(&snapshot, rva, 32, Renderer::C);
        assert_eq!(c.dialect, Some(Dialect::C), "{name}\n{}", c.source);
        let operator = if remainder { " % 10" } else { " / 10" };
        assert!(c.source.contains(operator), "{name}\n{}", c.source);
        let c_ast = c.ast.as_ref().unwrap();
        assert!(ast::check::validate(c_ast, Some(&ir)).is_empty());
        let idioms: Vec<_> = c_ast
            .exprs
            .iter()
            .filter_map(|expr| match &expr.kind {
                ast::ExprKind::Idiom {
                    rule,
                    args,
                    original,
                    proof,
                } => Some((rule, args, original, proof)),
                _ => None,
            })
            .collect();
        let [(rule, args, original, proof)] = idioms.as_slice() else {
            panic!("{name}: {idioms:?}")
        };
        assert_eq!(
            *rule,
            match (signed, remainder) {
                (true, true) => "signed_remainder",
                (false, true) => "unsigned_remainder",
                (true, false) => "signed_division",
                (false, false) => "unsigned_division",
            }
        );
        assert_eq!(args.len(), 2);
        assert!(matches!(
            c_ast.exprs[args[1].0 as usize].kind,
            ast::ExprKind::Const { bits: 10, .. }
        ));
        let closed_form = if remainder {
            "quotient_product_difference"
        } else {
            "reciprocal_multiply"
        };
        assert!(matches!(proof, ast::Proof::ClosedForm { rule } if rule == closed_form));
        assert!(matches!(
            c_ast.exprs[original.0 as usize].kind,
            ast::ExprKind::Intrinsic {
                native: Some(ast::NativeIntrinsic::IntegerEffect { .. }),
                ..
            }
        ));
        assert!(
            !ast.ast
                .as_ref()
                .unwrap()
                .exprs
                .iter()
                .any(|expr| matches!(expr.kind, ast::ExprKind::Idiom { .. }))
        );
        assert!(
            ir.instructions
                .iter()
                .any(|instruction| matches!(instruction.operation,
                    Operation::WideMultiply { signed: actual, .. } if actual == signed
                )),
            "{name}: {:#?}",
            ir.instructions
        );
        let observed = checked_output(
            Command::new(env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into()))
                .args(["-I", "-c", REFERENCE])
                .arg(&fixture)
                .arg(name)
                .arg(signed.to_string())
                .arg(serde_json::to_string(&values).unwrap()),
        );
        let native: Vec<u64> = serde_json::from_slice(&observed.stdout).unwrap();
        assert_eq!(native.len(), values.len());
        for (&value, &expected) in values.iter().zip(&native) {
            let state = || {
                let mut model = Machine::default();
                model.set_register(Gpr::Rcx, value);
                model.set_register(Gpr::Rsp, 0x4000);
                model
                    .map_memory(0x4000, 0x8000_u64.to_le_bytes().to_vec(), false)
                    .unwrap();
                model
            };
            assert_eq!(
                expected,
                match (signed, remainder) {
                    (true, true) => ((value as i64) % 10) as u64,
                    (false, true) => value % 10,
                    (true, false) => ((value as i64) / 10) as u64,
                    (false, false) => value / 10,
                }
            );
            assert_eq!(
                compare_leaf(&ast, &ir, 32, state)
                    .unwrap()
                    .machine
                    .register(Gpr::Rax),
                expected,
                "{name}({value:#x})"
            );
            assert_eq!(
                compare_leaf(&c, &ir, 32, state)
                    .unwrap()
                    .machine
                    .register(Gpr::Rax),
                expected
            );
        }
        let multiply = ir
            .instructions
            .iter()
            .find(|instruction| matches!(instruction.operation, Operation::WideMultiply { .. }))
            .unwrap();
        assert!(
            c_ast
                .elided
                .iter()
                .any(|elided| elided.va == multiply.source.va
                    && elided.reason == ast::ElisionReason::Folded)
        );
        assert!(
            ast.source_locations
                .iter()
                .any(|location| location.address == multiply.source.va)
        );
        let source = new_scratch().join("folded_division.c");
        fs::write(
            &source,
            c_runtime::unit(&format!("__declspec(dllexport) {}", c.source)),
        )
        .unwrap();
        for optimization in ["/Od", "/O2"] {
            let rebuilt = build(&msvc_x64_cl(), &source, &new_scratch(), optimization);
            let result = checked_output(
                Command::new(env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into()))
                    .args(["-I", "-c", REFERENCE])
                    .arg(rebuilt)
                    .arg(&c_ast.signature.name)
                    .arg(signed.to_string())
                    .arg(serde_json::to_string(&values).unwrap()),
            );
            let rebuilt: Vec<u64> = serde_json::from_slice(&result.stdout).unwrap();
            assert_eq!(rebuilt, native, "{name} at {optimization}");
            println!(
                "{name}: {} recompiled C comparisons at {optimization}",
                rebuilt.len()
            );
        }
        println!("{name} matched {} native optimized results", native.len());
    }
}

#[test]
#[ignore = "requires the MSVC x64 compiler, linker, and Windows Python"]
fn win64_c_preview_recovers_power_of_two_arithmetic() {
    use aletheia_core::cancellation::Cancellation;

    const CASES: &[(&str, Width, bool, bool, u64)] = &[
        ("unsigned_quotient_32", Width::W32, false, false, 8),
        ("unsigned_remainder_32", Width::W32, false, true, 8),
        ("unsigned_quotient_64", Width::W64, false, false, 1 << 63),
        ("unsigned_remainder_64", Width::W64, false, true, 1 << 30),
        (
            "unsigned_bit_reset_remainder_64",
            Width::W64,
            false,
            true,
            1 << 31,
        ),
        ("signed_quotient_32", Width::W32, true, false, 8),
        ("signed_half_32", Width::W32, true, false, 2),
        ("signed_quotient_64", Width::W64, true, false, 8),
        ("signed_half_64", Width::W64, true, false, 2),
        ("signed_large_quotient_64", Width::W64, true, false, 1 << 62),
        ("signed_word_quotient_64", Width::W64, true, false, 1 << 32),
        ("signed_remainder_64", Width::W64, true, true, 8),
        ("signed_parity_64", Width::W64, true, true, 2),
        ("signed_branch_remainder_2", Width::W32, true, true, 2),
        ("signed_branch_remainder_8", Width::W32, true, true, 8),
        (
            "signed_branch_remainder_16384",
            Width::W32,
            true,
            true,
            1 << 14,
        ),
        (
            "signed_branch_remainder_1073741824",
            Width::W32,
            true,
            true,
            1 << 30,
        ),
        ("signed_large_remainder_64", Width::W64, true, true, 1 << 62),
        ("signed_word_remainder_64", Width::W64, true, true, 1 << 32),
    ];
    const REFERENCE: &str = r#"
import ctypes, json, sys
dll, name, signed, width, inputs = sys.argv[1:]
func = getattr(ctypes.WinDLL(dll), name)
integer = getattr(ctypes, 'c_' + ('int' if signed == 'true' else 'uint') + width)
func.argtypes = (integer,)
func.restype = integer
mask = (1 << int(width)) - 1
print(json.dumps([func(value) & mask for value in json.loads(inputs)]))
"#;
    let cl = msvc_x64_cl();
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ast_power_of_two.c");
    let native = build(&cl, &source, &new_scratch(), "/O2");
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&native).unwrap());
    let exports = snapshot
        .pe_metadata(Cancellation::NEVER)
        .unwrap()
        .exports
        .unwrap();
    let python = env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into());

    for &(name, width, signed, remainder, divisor) in CASES {
        let entry = exports
            .entries
            .iter()
            .find(|entry| entry.names.iter().any(|export| export.text == name))
            .unwrap();
        let rva = u64::from(entry.target_rva);
        let ir = snapshot.lift_ir(rva, 32).unwrap();
        let view = render_native(&snapshot, rva, 32, Renderer::C);
        assert_eq!(view.dialect, Some(Dialect::C), "{name}\n{}", view.source);
        let operator = if remainder { '%' } else { '/' };
        assert!(
            view.source.contains(&format!(" {operator} {divisor}")),
            "{name}\n{}",
            view.source
        );
        let ast = view.ast.as_ref().unwrap();
        assert!(ast::check::validate(ast, Some(&ir)).is_empty(), "{name}");
        let branched = name.starts_with("signed_branch_remainder_");
        let expected_proof =
            if branched {
                assert_eq!(view.source.matches("return ").count(), 1, "{name}");
                assert!(!view.source.contains("if ("), "{name}");
                assert_eq!(ast.elided.len(), 7, "{name}");
                assert_eq!(view.source_locations.len(), 1, "{name}");
                assert_eq!(view.source_locations[0].address, ir.entry_va, "{name}");
                assert!(ir.instructions.iter().any(|instruction| {
                    matches!(instruction.operation, Operation::Branch { .. })
                }));
                "power_of_two_signed_branch"
            } else {
                "power_of_two"
            };
        let proof_count = ast.exprs.iter().filter(|expr| matches!(&expr.kind,
            ast::ExprKind::Idiom { proof: ast::Proof::ClosedForm { rule }, .. } if rule == expected_proof
        )).count();
        assert_eq!(proof_count, 1, "{name}");
        let mask = width.mask();
        let sign_bit = 1u64 << (width.bits() - 1);
        let mut values = vec![
            0,
            1,
            divisor - 1,
            divisor,
            divisor + 1,
            sign_bit - 1,
            sign_bit,
            sign_bit + 1,
            mask,
            mask - 1,
            mask.wrapping_sub(divisor),
            0u64.wrapping_sub(divisor) & mask,
        ];
        values.extend((0..84_u64).map(|i| i.wrapping_mul(0x9e37_79b9_7f4a_7c15) & mask));
        let invoke = |path: &Path, name: &str| -> Vec<u64> {
            let output = checked_output(
                Command::new(&python)
                    .args(["-I", "-c", REFERENCE])
                    .arg(path)
                    .arg(name)
                    .arg(signed.to_string())
                    .arg(width.bits().to_string())
                    .arg(serde_json::to_string(&values).unwrap()),
            );
            serde_json::from_slice(&output.stdout).unwrap()
        };
        let expected = invoke(&native, name);
        assert_eq!(expected.len(), values.len());
        for (&input, &result) in values.iter().zip(&expected) {
            let state = || {
                let mut machine = Machine::default();
                machine.set_register(Gpr::Rcx, input);
                machine.set_register(Gpr::Rsp, 0x4000);
                machine
                    .map_memory(0x4000, 0x8000_u64.to_le_bytes().to_vec(), false)
                    .unwrap();
                machine
            };
            let evaluated = compare_leaf(&view, &ir, 32, state).unwrap();
            assert_eq!(
                evaluated.machine.register(Gpr::Rax) & mask,
                result,
                "{name} {input:#x}"
            );
        }
        let source = new_scratch().join("folded_power.c");
        fs::write(
            &source,
            c_runtime::unit(&format!("__declspec(dllexport) {}", view.source)),
        )
        .unwrap();
        for optimization in ["/Od", "/O2"] {
            let rebuilt = build(&cl, &source, &new_scratch(), optimization);
            assert_eq!(
                invoke(&rebuilt, &ast.signature.name),
                expected,
                "{name} at {optimization}"
            );
        }
        println!(
            "{name}: {} native, AST-to-IR, and recompiled comparisons at each level",
            values.len()
        );
    }
}

#[test]
#[ignore = "requires the MSVC x64 assembler, linker, and Windows Python"]
fn win64_indirect_targets_match_masm() {
    use aletheia_core::cancellation::Cancellation;
    use aletheia_core::indirect::Kind;

    const EXPORTS: &[&str] = &[
        "register_jump",
        "pointer_jump",
        "pointer_call",
        "indexed_jump",
        "indexed_call",
    ];
    const REFERENCE: &str = r#"
import ctypes, json, sys
fixture = ctypes.WinDLL(sys.argv[1])
results = {}
for name in sys.argv[3:]:
    function = getattr(fixture, name)
    function.argtypes = (ctypes.c_uint32,)
    function.restype = ctypes.c_uint32
    results[name] = [function(value) for value in json.loads(sys.argv[2])]
print(json.dumps(results))
"#;
    let fixture = build_masm_fixture("ir_indirect", EXPORTS, &new_scratch());
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
    let exports = snapshot
        .pe_metadata(Cancellation::NEVER)
        .unwrap()
        .exports
        .unwrap();
    let values = [0_u32, 1, 42, 0x7fff_ffff, 0x8000_0000, u32::MAX];
    let observed = checked_output(
        Command::new(env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into()))
            .args(["-I", "-c", REFERENCE])
            .arg(&fixture)
            .arg(serde_json::to_string(&values).unwrap())
            .args(EXPORTS),
    );
    let native: std::collections::BTreeMap<String, Vec<u32>> =
        serde_json::from_slice(&observed.stdout).unwrap();
    for (name, kind, definitions, slots) in [
        ("register_jump", Kind::Jump, 2, 0),
        ("pointer_jump", Kind::Jump, 0, 1),
        ("pointer_call", Kind::Call, 0, 1),
        ("indexed_jump", Kind::Jump, 4, 2),
        ("indexed_call", Kind::Call, 5, 2),
    ] {
        let entry = exports
            .entries
            .iter()
            .find(|entry| entry.names.iter().any(|export| export.text == name))
            .unwrap();
        let rva = u64::from(entry.target_rva);
        let analysis = snapshot.analyze_ir(rva, 100).unwrap();
        let [proof] = analysis.ir.indirect_targets.as_slice() else {
            panic!("single target for {name}: {:?}", analysis.ir.warnings);
        };
        assert_eq!(proof.kind, kind);
        assert_eq!(proof.definitions.len(), definitions);
        assert_eq!(proof.pointer_slots.len(), slots);
        if kind == Kind::Call {
            assert_eq!(analysis.frame.call_sites[0].target_va, proof.target_va);
            assert_eq!(analysis.frame.call_sites[0].arguments[0].position, 1);
        }
        assert_seeded_ast_validation(&snapshot, rva, name);
        if slots == 2 {
            let [entry, root] = proof.pointer_slots.as_slice() else {
                unreachable!()
            };
            assert_eq!(u64::from_le_bytes(root.bytes) + 8, entry.va);
            assert_eq!(u64::from_le_bytes(entry.bytes), proof.target_va);
            let view = snapshot.disassemble_function(rva, 100).unwrap();
            assert!(view.references.iter().any(|reference| matches!(&reference.detail,
                Some(aletheia_core::references::ReferenceDetail::IndirectTarget { definitions, pointer_slots })
                    if reference.source == proof.source_va && reference.target == proof.target_va
                        && definitions == &proof.definitions && pointer_slots == &proof.pointer_slots
            )));
        }
        let leaf = snapshot.lift_ir(proof.target_va, 100).unwrap();
        let replay = if proof.kind == Kind::Jump {
            &analysis.ir
        } else {
            &leaf
        };
        assert_eq!(native[name].len(), values.len());
        for (input, expected) in values.into_iter().zip(&native[name]) {
            let mut model = Machine::default();
            model.set_register(Gpr::Rcx, u64::from(input));
            model.set_register(Gpr::Rsp, 0x4000);
            model
                .map_memory(0x4000, 0x8000u64.to_le_bytes().to_vec(), true)
                .unwrap();
            for slot in &proof.pointer_slots {
                model
                    .map_memory(slot.va, slot.bytes.to_vec(), false)
                    .unwrap();
            }
            assert_eq!(
                model.run(replay, 40).unwrap().machine.register(Gpr::Rax) as u32,
                *expected
            );
        }
        println!("{name}: {} comparisons at RVA {rva:#x}", values.len());
    }
}

#[test]
#[ignore = "requires MSVC x64 and the Windows SDK"]
fn win64_import_enums_follow_proven_stack_stores() {
    use aletheia_core::cancellation::Cancellation;
    use aletheia_core::ir::deobf::{Input, InputOrigin, MemoryInput, RegisterInput};
    use aletheia_core::ir::{Address, Gpr, Location, Operation, Width};

    let cl = msvc_x64_cl();
    let sdk = PathBuf::from(env::var_os("ProgramFiles(x86)").unwrap()).join("Windows Kits/10/Lib");
    let user32 = fs::read_dir(sdk)
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.path().join("um/x64/user32.lib"))
        .filter(|path| path.is_file())
        .max()
        .expect("Windows SDK x64 user32.lib");
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ir_win32_arguments.c");
    let scratch = new_scratch();
    for optimization in ["/Od", "/O2"] {
        let directory = scratch.join(&optimization[1..]);
        fs::create_dir(&directory).unwrap();
        let fixture = build_fixture(
            &cl,
            &source,
            &directory,
            optimization,
            false,
            std::slice::from_ref(&user32),
            &[],
        );
        let image = AnalysisSnapshot::from_bytes(fs::read(fixture).unwrap());
        let exports = image
            .pe_metadata(Cancellation::NEVER)
            .unwrap()
            .exports
            .unwrap();
        let entry = |name: &str| {
            u64::from(
                exports
                    .entries
                    .iter()
                    .find(|entry| entry.names.iter().any(|export| export.text == name))
                    .unwrap()
                    .target_rva,
            )
        };
        for (name, target) in [
            ("draw_known", 0x2000_0000_u64),
            ("draw_unknown", 0x2000_0000),
            ("draw_choice", 0x2000_0000),
            ("message_known", 0x2000_0100),
            ("message_grouped", 0x2000_0100),
        ] {
            let address = entry(name);
            let ir = image.lift_ir(address, 150).unwrap();
            let view = image
                .decompile_with_renderer(
                    address,
                    150,
                    Default::default(),
                    Renderer::Ast,
                    Cancellation::NEVER,
                )
                .unwrap();
            let [import] = view.import_calls.as_slice() else {
                panic!("{optimization} {name}: expected one import call");
            };
            let pages = vec![MemoryInput {
                va: import.slot_va,
                bytes: target.to_le_bytes().to_vec(),
            }];
            let inputs = (0..64_u32)
                .map(|index| Input {
                    index,
                    origin: InputOrigin::Supplied,
                    registers: [Gpr::Rcx, Gpr::Rdx, Gpr::R8, Gpr::R9]
                        .into_iter()
                        .enumerate()
                        .map(|(position, register)| RegisterInput {
                            register,
                            value: u64::from(index.wrapping_mul(0x9e37_79b9))
                                .rotate_left(position as u32 * 5),
                        })
                        .collect(),
                    xmm: Vec::new(),
                    memory: Vec::new(),
                })
                .collect();
            let report = eval::validate_inputs(
                view.ast.as_ref().unwrap(),
                &ir,
                inputs,
                pages,
                Cancellation::NEVER,
            )
            .unwrap();
            assert_ast_validation(&report, &format!("{optimization} {name}"), &view);
        }
        let rva = entry("draw_known");
        let pseudocode = image.decompile(rva, 150).unwrap();
        let [call] = pseudocode.import_calls.as_slice() else {
            panic!("{pseudocode:?}")
        };
        assert_eq!(call.symbol, "DrawTextW");
        let [format] = call.symbolic_arguments.as_slice() else {
            panic!("{pseudocode:?}")
        };
        assert_eq!(
            (format.position, format.name.as_str(), format.bits.as_str()),
            (5, "format", "0x421")
        );
        assert_eq!(format.names, ["DT_CALCRECT", "DT_CENTER", "DT_SINGLELINE"]);
        let annotation_line = pseudocode
            .source
            .lines()
            .position(|line| {
                line.trim() == "/* format = DT_CALCRECT | DT_CENTER | DT_SINGLELINE */"
            })
            .unwrap()
            + 1;
        let ir = image.lift_ir(rva, 150).unwrap();
        let defining_store = ir
            .instructions
            .iter()
            .find(|instruction| instruction.source == format.definition)
            .unwrap();
        assert!(matches!(
            defining_store.operation,
            Operation::Move {
                destination: Location::Memory {
                    address: Address {
                        base: Some(Gpr::Rsp),
                        index: None,
                        displacement: 0x20,
                        ..
                    },
                    width: Width::W32 | Width::W64,
                },
                ..
            }
        ));
        assert!(
            pseudocode
                .source_locations
                .iter()
                .any(|location| location.line == annotation_line
                    && location.address == format.definition.va)
        );

        for name in ["draw_unknown", "draw_choice"] {
            let result = image.decompile(entry(name), 150).unwrap();
            let [call] = result.import_calls.as_slice() else {
                panic!("{result:?}")
            };
            assert_eq!(call.symbol, "DrawTextW");
            assert!(
                call.symbolic_arguments.is_empty(),
                "{optimization} {name}: {result:?}"
            );
        }
        let result = image.decompile(entry("message_known"), 150).unwrap();
        let [call] = result.import_calls.as_slice() else {
            panic!("{result:?}")
        };
        let [style] = call.symbolic_arguments.as_slice() else {
            panic!("{result:?}")
        };
        assert_eq!(call.symbol, "MessageBoxW");
        assert_eq!(style.position, 4);
        assert_eq!(style.names, ["MB_ICONEXCLAMATION"]);

        let rva = entry("message_grouped");
        let result = image.decompile(rva, 150).unwrap();
        let [call] = result.import_calls.as_slice() else {
            panic!("{result:?}");
        };
        let [style] = call.symbolic_arguments.as_slice() else {
            panic!("{result:?}");
        };
        assert_eq!(
            (style.position, style.name.as_str(), style.bits.as_str()),
            (4, "uType", "0x40134")
        );
        assert_eq!(
            style.names,
            [
                "MB_YESNO",
                "MB_ICONEXCLAMATION",
                "MB_DEFBUTTON2",
                "MB_TOPMOST"
            ]
        );
        let ir = image.lift_ir(rva, 150).unwrap();
        let instruction = ir
            .instructions
            .iter()
            .find(|instruction| instruction.source == style.definition)
            .unwrap();
        assert!(
            matches!(instruction.operation, Operation::Move { destination: Location::Register { register }, .. } if register.parent == Gpr::R9)
        );
        let location = result.source_locations.iter().find(|location| {
            location.address == style.definition.va
                && result
                    .source
                    .lines()
                    .nth(location.line - 1)
                    .is_some_and(|line| {
                        line.contains(
                            "uType = MB_YESNO | MB_ICONEXCLAMATION | MB_DEFBUTTON2 | MB_TOPMOST",
                        )
                    })
        });
        assert!(location.is_some(), "{}", result.source);
        println!(
            "{optimization} MessageBoxW style {} has four names and source {:#x}",
            style.bits, style.definition.va
        );
    }
}

#[test]
#[ignore = "requires MSVC x64, the Windows SDK, and Windows Python"]
fn win64_c_seh_regions_match_msvc() {
    use aletheia_core::pe::seh::{Action, EdgeKind};
    use aletheia_core::references::{ReferenceDetail, ReferenceKind};
    const REFERENCE: &str = r#"
import ctypes, json, sys
fixture = ctypes.WinDLL(sys.argv[1])
results = {}
for name in ('seh_filter', 'seh_cleanup'):
    function = getattr(fixture, name)
    function.argtypes = (ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32))
    function.restype = ctypes.c_uint32
    results[name] = []
    for raise_exception, initial in json.loads(sys.argv[2]):
        counter = ctypes.c_uint32(initial)
        result = function(raise_exception, ctypes.byref(counter))
        results[name].append([result, counter.value])
print(json.dumps(results))
"#;
    let cl = msvc_x64_cl();
    let vc = cl.ancestors().nth(4).unwrap();
    let sdk = PathBuf::from(env::var_os("ProgramFiles(x86)").unwrap()).join("Windows Kits/10/Lib");
    let kernel = fs::read_dir(sdk)
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.path().join("um/x64/kernel32.lib"))
        .filter(|path| path.is_file())
        .max()
        .expect("Windows SDK x64 kernel32.lib");
    let libraries = [vc.join("lib/x64/vcruntime.lib"), kernel];
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ir_seh.c");
    let scratch = new_scratch();
    let inputs: Vec<_> = [0u32, 4, 0xffff_fffc]
        .into_iter()
        .flat_map(|value| [(0, value), (1, value)])
        .collect();
    for optimization in ["/Od", "/O2"] {
        let directory = scratch.join(&optimization[1..]);
        fs::create_dir(&directory).unwrap();
        let fixture = build_fixture(
            &cl,
            &source,
            &directory,
            optimization,
            false,
            &libraries,
            &[],
        );
        let raw = fs::read(&fixture).unwrap();
        let snapshot = AnalysisSnapshot::from_bytes(raw.clone());
        let observed = checked_output(
            Command::new(env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into()))
                .args(["-I", "-c", REFERENCE])
                .arg(&fixture)
                .arg(serde_json::to_string(&inputs).unwrap()),
        );
        let native: std::collections::BTreeMap<String, Vec<[u32; 2]>> =
            serde_json::from_slice(&observed.stdout).unwrap();
        let mut seen = std::collections::BTreeSet::new();
        for export in snapshot
            .function_catalog
            .candidates
            .iter()
            .filter(|candidate| candidate.sources.contains(&FunctionSource::Export))
        {
            let entry = u64::from(export.rva);
            let view = snapshot.disassemble_function(entry, 240).unwrap();
            let analysis = snapshot.analyze_ir(entry, 240).unwrap();
            let table = view
                .seh
                .as_ref()
                .unwrap_or_else(|| panic!("{:?}", view.warnings));
            assert_eq!(analysis.ir.seh.as_ref(), Some(table));
            assert_eq!(table.import.symbol, "__C_specific_handler");
            assert_eq!(
                table.import.library.to_ascii_lowercase(),
                "vcruntime140.dll"
            );
            let cleanup = table
                .scopes
                .iter()
                .any(|scope| matches!(scope.action, Action::Finally { .. }));
            let name = if cleanup { "seh_cleanup" } else { "seh_filter" };
            assert!(seen.insert(name));
            assert_exception_call_validation(
                &snapshot,
                &analysis.ir,
                &format!("{optimization} {name}"),
                Some("RaiseException"),
            );
            assert_eq!(table.scopes.len(), if cleanup { 2 } else { 1 });
            let edge_roles: Vec<_> = view
                .references
                .iter()
                .filter_map(|reference| {
                    if let Some(ReferenceDetail::ExceptionScope {
                        role,
                        end_rva,
                        record_rva,
                        bytes,
                    }) = &reference.detail
                    {
                        assert_eq!(reference.kind, ReferenceKind::Exception);
                        let index = (record_rva - table.table_rva) as usize;
                        assert_eq!(bytes, &raw[table.file_offset + index..][..16]);
                        let scope = table
                            .scopes
                            .iter()
                            .find(|scope| scope.record_rva == *record_rva)
                            .unwrap();
                        assert_eq!(*end_rva, scope.end_rva);
                        assert_eq!(
                            reference.source,
                            snapshot.pe.image_base + u64::from(scope.begin_rva)
                        );
                        Some(*role)
                    } else {
                        None
                    }
                })
                .collect();
            assert!(edge_roles.contains(&EdgeKind::Landing));
            assert_eq!(edge_roles.contains(&EdgeKind::Cleanup), cleanup);
            assert_eq!(
                edge_roles.contains(&EdgeKind::Filter),
                !cleanup || optimization == "/Od"
            );
            let image_base = analysis.ir.entry_va - entry;
            let structured = render_native(&snapshot, entry, 240, Renderer::Ast);
            assert!(
                structured.source.contains("__try {"),
                "{}",
                structured.source
            );
            assert!(!structured.source.contains("C structured exception regions"));
            let handlers = inline_exception_handlers(&structured);
            assert_eq!(handlers.len(), table.scopes.len());
            for scope in &table.scopes {
                let record = image_base + u64::from(scope.record_rva);
                let handler = handlers
                    .iter()
                    .find(|handler| handler.native.as_ref().unwrap().record_va == record)
                    .unwrap();
                let (target, filter, heading) = match scope.action {
                    Action::Except {
                        filter_rva,
                        landing_rva,
                    } => (landing_rva, filter_rva, "__except ("),
                    Action::Finally { funclet_rva } => (funclet_rva, None, "__finally {"),
                };
                assert_inline_exception_handler(
                    &snapshot,
                    &structured,
                    handler,
                    record,
                    image_base + u64::from(target),
                    filter.map(|rva| image_base + u64::from(rva)),
                    heading,
                );
            }
            // Exercise the outline independently through the legacy entry point.
            let pseudocode = render_native(&snapshot, entry, 240, Renderer::Legacy);
            let mut lines = pseudocode.source.lines().enumerate();
            lines
                .find(|(_, line)| line.contains("C structured exception regions"))
                .expect("validated SEH outline");
            let mut assert_line = |expected: String, rva: Option<u32>| {
                let (index, line) = lines.next().unwrap();
                assert_eq!(line.trim_start(), expected, "{name} {optimization}");
                assert_eq!(
                    pseudocode
                        .source_locations
                        .iter()
                        .find(|location| location.line == index + 1)
                        .map(|location| location.address),
                    rva.map(|rva| image_base + u64::from(rva)),
                );
            };
            for scope in &table.scopes {
                assert_line(
                    format!(
                        "* __try [RVA {:#x}, {:#x}) (scope record RVA {:#x})",
                        scope.begin_rva, scope.end_rva, scope.record_rva,
                    ),
                    Some(scope.begin_rva),
                );
                match scope.action {
                    Action::Except {
                        filter_rva,
                        landing_rva,
                    } => {
                        let expected = match filter_rva {
                            Some(rva) => format!("* __except (filter at RVA {rva:#x})"),
                            None => "* __except (EXCEPTION_EXECUTE_HANDLER)".into(),
                        };
                        assert_line(expected, filter_rva);
                        assert_line(
                            format!("*     landing at RVA {landing_rva:#x}"),
                            Some(landing_rva),
                        );
                    }
                    Action::Finally { funclet_rva } => assert_line(
                        format!("* __finally (cleanup at RVA {funclet_rva:#x})"),
                        Some(funclet_rva),
                    ),
                }
            }
            assert_line("*/".into(), None);
            assert_eq!(native[name].len(), inputs.len());
            for (&(raise_exception, initial), &[returned, counter]) in
                inputs.iter().zip(&native[name])
            {
                let increment =
                    2 + if raise_exception == 0 { 4 } else { 8 } + if cleanup { 16 } else { 0 };
                assert_eq!(returned, initial.wrapping_add(increment));
                assert_eq!(counter, returned);
            }

            let mut mutations = Vec::new();
            for (rel, value) in [
                (0, u32::MAX),                      // scope count
                (4, table.scopes[0].begin_rva + 1), // inside the first instruction
                (8, table.scopes[0].begin_rva + 1), // split-instruction end
                (12, table.table_rva),              // filter or cleanup redirected to xdata
            ] {
                let mut altered = raw.clone();
                let offset = table.file_offset + rel;
                altered[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
                mutations.push(altered);
            }
            let mut altered = raw.clone();
            let symbol = b"__C_specific_handler\0";
            let offset = altered
                .windows(symbol.len())
                .position(|bytes| bytes == symbol)
                .unwrap();
            altered[offset + 2] = b'X';
            mutations.push(altered);
            for altered in mutations {
                let changed_snapshot = AnalysisSnapshot::from_bytes(altered);
                let changed = changed_snapshot.disassemble_function(entry, 240).unwrap();
                assert!(
                    changed.seh.is_none(),
                    "{name} {optimization}: invalid table accepted"
                );
                assert!(
                    changed
                        .references
                        .iter()
                        .all(|reference| reference.kind != ReferenceKind::Exception)
                );
                assert_eq!(
                    serde_json::to_value(&changed.blocks).unwrap(),
                    serde_json::to_value(&view.blocks).unwrap()
                );
                assert!(
                    !changed_snapshot
                        .decompile(entry, 240)
                        .unwrap()
                        .source
                        .contains("C structured exception regions")
                );
            }
        }
        assert_eq!(seen.len(), 2);
        println!(
            "{optimization} SEH: {} native observations across filter, landing, and cleanup paths",
            inputs.len() * seen.len()
        );
    }
}

#[test]
#[ignore = "requires MSVC x64, the Windows SDK, and Windows Python"]
fn win64_cxx_exception_regions_match_msvc() {
    use aletheia_core::pe::cxx_eh::{EdgeKind, Format};
    use aletheia_core::references::{ReferenceDetail, ReferenceKind};
    const REFERENCE: &str = r#"
import ctypes, json, sys
function = ctypes.WinDLL(sys.argv[1]).cxx_exception
function.argtypes = (ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32))
function.restype = ctypes.c_uint32
results = []
for mode, initial in json.loads(sys.argv[2]):
    counter = ctypes.c_uint32(initial)
    result = function(mode, ctypes.byref(counter))
    results.append([result, counter.value])
print(json.dumps(results))
"#;
    let cl = msvc_x64_cl();
    let vc = cl.ancestors().nth(4).unwrap();
    let sdk = PathBuf::from(env::var_os("ProgramFiles(x86)").unwrap()).join("Windows Kits/10/Lib");
    let ucrt = fs::read_dir(sdk)
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.path().join("ucrt/x64/ucrt.lib"))
        .filter(|path| path.is_file())
        .max()
        .expect("Windows SDK x64 ucrt.lib");
    let libraries = [
        vc.join("lib/x64/vcruntime.lib"),
        vc.join("lib/x64/msvcrt.lib"),
        ucrt,
    ];
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ir_cxx_eh.cpp");
    let scratch = new_scratch();
    let inputs: Vec<_> = [0u32, 17, u32::MAX]
        .into_iter()
        .flat_map(|value| [(0, value), (1, value), (2, value)])
        .collect();
    for (format, label, flag) in [
        (Format::FrameHandler3, "FH3", "/d2FH4-"),
        (Format::FrameHandler4, "FH4", "/d2FH4"),
    ] {
        for optimization in ["/Od", "/O2"] {
            let directory = scratch.join(format!("{label}-{}", &optimization[1..]));
            fs::create_dir(&directory).unwrap();
            let fixture = build_fixture(
                &cl,
                &source,
                &directory,
                optimization,
                false,
                &libraries,
                &["/EHsc", flag],
            );
            let raw = fs::read(&fixture).unwrap();
            let snapshot = AnalysisSnapshot::from_bytes(raw.clone());
            let export = snapshot
                .function_catalog
                .candidates
                .iter()
                .find(|candidate| candidate.sources.contains(&FunctionSource::Export))
                .unwrap();
            let entry = u64::from(export.rva);
            let view = snapshot.disassemble_function(entry, 240).unwrap();
            let table = view
                .cxx_eh
                .as_ref()
                .unwrap_or_else(|| panic!("{label} {optimization}: {:?}", view.warnings));
            assert_eq!(table.format, format);
            let analysis = snapshot.analyze_ir(entry, 240).unwrap();
            assert_eq!(analysis.ir.cxx_eh.as_ref(), Some(table));
            assert_exception_call_validation(
                &snapshot,
                &analysis.ir,
                &format!("{label} {optimization} cxx_exception"),
                None,
            );
            let [try_block] = table.try_blocks.as_slice() else {
                panic!("expected one try block")
            };
            let [typed, fallback] = try_block.handlers.as_slice() else {
                panic!("typed and catch-all funclets")
            };
            assert!(typed.type_descriptor_rva.is_some());
            assert!(fallback.type_descriptor_rva.is_none());
            let cleanup = table
                .unwind_map
                .iter()
                .find(|step| step.action_rva.is_some())
                .unwrap();
            assert_eq!(
                cleanup.object.is_some(),
                format == Format::FrameHandler4 && optimization == "/O2"
            );
            let active = table
                .regions
                .iter()
                .find(|region| {
                    region
                        .edges
                        .iter()
                        .any(|edge| edge.role == EdgeKind::Cleanup)
                })
                .unwrap();
            let expected = [
                typed.target_rva,
                fallback.target_rva,
                cleanup.action_rva.unwrap(),
            ];
            for target in expected {
                assert!(view.references.iter().any(|reference| {
                    reference.kind == ReferenceKind::Exception
                        && reference.source == snapshot.pe.image_base + u64::from(active.begin_rva)
                        && reference.target == snapshot.pe.image_base + u64::from(target)
                        && matches!(reference.detail, Some(ReferenceDetail::CppException { state_record_rva, .. })
                            if state_record_rva == active.state_record_rva)
                }));
            }
            let structured = render_native(&snapshot, entry, 240, Renderer::Ast);
            assert!(structured.source.contains("try {"), "{}", structured.source);
            assert!(!structured.source.contains("C++ exception regions"));
            let handlers = inline_exception_handlers(&structured);
            assert_eq!(handlers.len(), 3, "{}", structured.source);
            let base = snapshot.pe.image_base;
            let by_target = |rva| {
                handlers
                    .iter()
                    .copied()
                    .find(|handler| {
                        handler.native.as_ref().unwrap().entry_va == base + u64::from(rva)
                    })
                    .unwrap()
            };
            for (catch, heading) in [(typed, "catch (int)"), (fallback, "catch (...)")] {
                assert_inline_exception_handler(
                    &snapshot,
                    &structured,
                    by_target(catch.target_rva),
                    base + u64::from(try_block.record_rva),
                    base + u64::from(catch.target_rva),
                    None,
                    heading,
                );
            }
            let cleanup_target = cleanup.action_rva.unwrap();
            assert_inline_exception_handler(
                &snapshot,
                &structured,
                by_target(cleanup_target),
                base + u64::from(cleanup.record_rva),
                base + u64::from(cleanup_target),
                None,
                "unwind_cleanup {",
            );
            assert!(
                render_native(&snapshot, entry, 240, Renderer::Legacy)
                    .source
                    .contains("C++ exception regions")
            );
            let observed = checked_output(
                Command::new(env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into()))
                    .args(["-I", "-c", REFERENCE])
                    .arg(&fixture)
                    .arg(serde_json::to_string(&inputs).unwrap()),
            );
            let native: Vec<[u32; 2]> = serde_json::from_slice(&observed.stdout).unwrap();
            assert_eq!(native.len(), inputs.len());
            for (&(mode, initial), &[returned, counter]) in inputs.iter().zip(&native) {
                assert_eq!(returned, initial.wrapping_add([22, 33, 50][mode]));
                assert_eq!(counter, returned);
            }

            let offset = |rva: u32| {
                let section = snapshot
                    .pe
                    .sections
                    .iter()
                    .find(|section| section.contains_rva(rva))
                    .unwrap();
                (section.raw_ptr + rva - section.vaddr) as usize
            };
            let mut malformed_header = raw.clone();
            let at = offset(table.info_rva);
            match format {
                Format::FrameHandler3 => malformed_header[at] = 0,
                Format::FrameHandler4 => malformed_header[at] |= 0x80,
            }
            let mut malformed_state = raw.clone();
            let at = offset(cleanup.record_rva);
            match format {
                Format::FrameHandler3 => {
                    malformed_state[at..at + 4].copy_from_slice(&i32::MAX.to_le_bytes())
                }
                Format::FrameHandler4 => malformed_state[at] = 0,
            }
            let mut malformed_target = raw.clone();
            let target = cleanup.action_rva.unwrap().to_le_bytes();
            let after = malformed_target[at..at + 12]
                .windows(4)
                .position(|bytes| bytes == target)
                .unwrap();
            malformed_target[at + after..at + after + 4]
                .copy_from_slice(&table.info_rva.to_le_bytes());
            for changed in [malformed_header, malformed_state, malformed_target] {
                let view = AnalysisSnapshot::from_bytes(changed)
                    .disassemble_function(entry, 240)
                    .unwrap();
                assert!(view.cxx_eh.is_none());
                assert!(
                    view.references
                        .iter()
                        .all(|reference| reference.kind != ReferenceKind::Exception)
                );
                assert!(
                    view.warnings
                        .iter()
                        .any(|warning| warning.contains("C++ exception data"))
                );
            }
            println!(
                "{label} {optimization}: {} native observations at RVA {:#x}",
                inputs.len(),
                export.rva
            );
        }
    }
}

fn inline_exception_handlers(view: &DecompiledFunction) -> Vec<&ast::Handler> {
    view.ast
        .as_ref()
        .unwrap()
        .stmts
        .iter()
        .flat_map(|node| match &node.kind {
            ast::StmtKind::Try { handlers, .. } => handlers.as_slice(),
            _ => &[],
        })
        .collect()
}

fn fixture_handler_statements(ast: &ast::FunctionAst, body: ast::StmtId) -> Vec<&ast::Stmt> {
    let mut pending = vec![body];
    let mut statements = Vec::new();
    while let Some(id) = pending.pop() {
        let statement = &ast.stmts[id.0 as usize];
        match &statement.kind {
            ast::StmtKind::Block(children) => pending.extend(children.iter().rev().copied()),
            ast::StmtKind::If {
                then, otherwise, ..
            } => {
                statements.push(statement);
                pending.extend(otherwise);
                pending.push(*then);
            }
            _ => statements.push(statement),
        }
    }
    statements
}

fn assert_inline_exception_handler(
    snapshot: &AnalysisSnapshot,
    view: &DecompiledFunction,
    handler: &ast::Handler,
    record_va: u64,
    entry_va: u64,
    filter_va: Option<u64>,
    heading: &str,
) {
    let ast = view.ast.as_ref().unwrap();
    let native = handler.native.as_ref().unwrap();
    assert_eq!((native.record_va, native.entry_va), (record_va, entry_va));
    assert_eq!(
        native.filter.as_ref().map(|filter| filter.entry_va),
        filter_va
    );
    let linked_line = |va, prefix: &str| {
        let lines: Vec<_> = view.source.lines().collect();
        assert!(
            view.source_locations.iter().any(|location| {
                location.address == va && lines[location.line - 1].trim_start().starts_with(prefix)
            }),
            "{va:#x} {prefix}\n{}",
            view.source
        );
    };
    let assert_fragment = |body: ast::StmtId, entry: u64| {
        let statements = fixture_handler_statements(ast, body);
        assert_eq!(statements[0].origins[0].va, entry);
        let mut lifted = 0;
        let mut transfers = 0;
        for instruction in statements {
            let va = instruction.origins[0].va;
            let decoded = snapshot.lift_ir(va, 1).unwrap();
            let original = decoded.instructions.first().unwrap();
            assert_eq!(original.source.va, va);
            match instruction.kind {
                ast::StmtKind::ExceptionTransfer(ast::ExceptionTransfer::Return {
                    stack_adjust,
                }) => {
                    assert_eq!(original.operation, Operation::Return { stack_adjust });
                    linked_line(va, "return_from_funclet();");
                    transfers += 1;
                }
                ast::StmtKind::ExceptionTransfer(ast::ExceptionTransfer::Jump { target_va }) => {
                    if instruction.origins[0].role == ast::Role::Scaffolding {
                        assert_eq!(original.source.next_va(), Some(target_va));
                        assert!(
                            view.source
                                .contains(&format!("transfer_from_handler({target_va:#x});"))
                        );
                    } else {
                        assert_eq!(
                            original.operation,
                            Operation::Jump {
                                target: aletheia_core::ir::Target::Direct { va: target_va }
                            }
                        );
                        linked_line(va, &format!("transfer_from_handler({target_va:#x});"));
                    }
                    transfers += 1;
                }
                ast::StmtKind::If {
                    cond, otherwise, ..
                } => {
                    assert!(
                        otherwise.is_some(),
                        "expected both filter arms to be structured"
                    );
                    let mut condition_node = &ast.exprs[cond.0 as usize].kind;
                    if let ast::ExprKind::Unary {
                        op: ast::UnaryOperator::LogicalNot,
                        a,
                    } = condition_node
                    {
                        condition_node = &ast.exprs[a.0 as usize].kind;
                    }
                    let ast::ExprKind::Intrinsic {
                        native:
                            Some(ast::NativeIntrinsic::Branch {
                                condition,
                                target_va,
                                fallthrough_va,
                                ..
                            }),
                        ..
                    } = condition_node
                    else {
                        panic!("expected the filter's native branch condition");
                    };
                    assert_eq!(
                        original.operation,
                        Operation::Branch {
                            condition: *condition,
                            target_va: *target_va,
                            fallthrough_va: *fallthrough_va
                        }
                    );
                    linked_line(va, "if (");
                }
                ast::StmtKind::Eval(id) => {
                    let ast::ExprKind::Intrinsic {
                        evidence: Some(text),
                        native: Some(effect),
                        ..
                    } = &ast.exprs[id.0 as usize].kind
                    else {
                        panic!("expected typed handler operation");
                    };
                    match effect {
                        ast::NativeIntrinsic::IntegerEffect { source, operation }
                        | ast::NativeIntrinsic::VectorEffect { source, operation } => {
                            assert_eq!(
                                (*source, operation.as_ref()),
                                (original.source, &original.operation)
                            );
                        }
                        ast::NativeIntrinsic::Call {
                            source,
                            target,
                            return_va,
                        } => {
                            assert_eq!(*source, original.source);
                            assert_eq!(
                                original.operation,
                                Operation::Call {
                                    target: *target,
                                    return_va: *return_va
                                }
                            );
                        }
                        _ => panic!("expected a modeled handler effect"),
                    }
                    linked_line(va, text);
                    lifted += 1;
                }
                _ => panic!(
                    "unexpected handler statement at {va:#x}: {:?}",
                    instruction.kind
                ),
            }
        }
        assert_ne!(lifted, 0, "expected lifted operations at {entry:#x}");
        assert_ne!(transfers, 0, "expected a typed exit at {entry:#x}");
    };
    linked_line(record_va, heading);
    assert_fragment(handler.body, entry_va);
    if let Some(filter) = &native.filter {
        linked_line(filter.entry_va, "filter_funclet(");
        assert_fragment(filter.body, filter.entry_va);
    }
}

#[test]
#[ignore = "requires the MSVC x64 assembler, AVX, and Windows Python"]
fn win64_packed_conversions_match_masm() {
    use aletheia_core::cancellation::Cancellation;
    use aletheia_core::ir::{PackedConversion, PackedLocation, Xmm};

    const STACK: u64 = 0x8000;
    const INPUT: u64 = 0xa000;
    const OUTPUT: u64 = 0x9000;
    const INTEGER: [u64; 32] = [
        0,
        1,
        0xffff_ffff,
        3,
        0xffff_fffd,
        127,
        0xffff_ff80,
        255,
        0xffff_ff00,
        0x7fff_ffff,
        0x8000_0000,
        0x7fff_fffe,
        0x8000_0001,
        0x0100_0000,
        0x0100_0001,
        0x0100_0002,
        0x0100_0003,
        0x0100_0004,
        0xfeff_ffff,
        0xfeff_fffd,
        0x01ff_ffff,
        0x0200_0002,
        0x0300_0004,
        0x4000_0001,
        0x4000_0040,
        0x4000_0041,
        0xbfff_ffbf,
        0x00ff_ffff,
        0xf123_4567,
        0x1234_5678,
        0xaaaa_aaaa,
        0x5555_5555,
    ];
    const SINGLE: [u64; 32] = [
        0,
        0x8000_0000,
        1,
        0x8000_0001,
        0x007f_ffff,
        0x807f_ffff,
        0x0080_0000,
        0x8080_0000,
        0x3eff_ffff,
        0x3f00_0000,
        0x3f00_0001,
        0xbeff_ffff,
        0xbf00_0000,
        0xbf00_0001,
        0x3fc0_0000,
        0xbfc0_0000,
        0x4020_0000,
        0xc020_0000,
        0x4eff_ffff,
        0x4f00_0000,
        0xcf00_0000,
        0xcf00_0001,
        0x7f7f_ffff,
        0xff7f_ffff,
        0x7f80_0000,
        0xff80_0000,
        0x7fc0_1234,
        0xffc5_4321,
        0x7f80_0001,
        0xff81_2345,
        0x4b80_0001,
        0xcb80_0001,
    ];
    const DOUBLE: [u64; 32] = [
        0,
        0x8000_0000_0000_0000,
        1,
        0x8000_0000_0000_0001,
        0x000f_ffff_ffff_ffff,
        0x0010_0000_0000_0000,
        0x3690_0000_0000_0000,
        0xb690_0000_0000_0001,
        0x36a0_0000_0000_0000,
        0x380f_ffff_e000_0000,
        0x3810_0000_0000_0000,
        0x47ef_ffff_e000_0000,
        0x47ef_ffff_f000_0000,
        0xc7ef_ffff_f000_0000,
        0x3ff0_0000_1000_0000,
        0xbff0_0000_1000_0000,
        0.5_f64.to_bits(),
        (-0.5_f64).to_bits(),
        1.5_f64.to_bits(),
        (-2.5_f64).to_bits(),
        2_147_483_647.5_f64.to_bits(),
        2_147_483_648.0_f64.to_bits(),
        (-2_147_483_648.0_f64).to_bits(),
        (-2_147_483_648.5_f64).to_bits(),
        0x7fef_ffff_ffff_ffff,
        0xffef_ffff_ffff_ffff,
        0x7ff0_0000_0000_0000,
        0xfff0_0000_0000_0000,
        0x7ff8_0123_4567_89ab,
        0xfff8_1234_5678_9abc,
        0x7ff0_0000_0000_0001,
        0xfff5_4321_9876_5432,
    ];

    struct Shape {
        name: String,
        conversion: PackedConversion,
        lanes: usize,
        source_bytes: usize,
        result_bytes: usize,
        source_offset: usize,
        vex: bool,
    }

    let mut shapes = Vec::new();
    let mut input_sets = Vec::new();
    for (name, conversion, source_lane_bytes, result_lane_bytes, values) in [
        ("cvtdq2ps", PackedConversion::DqToPs, 4, 4, &INTEGER),
        ("cvtdq2pd", PackedConversion::DqToPd, 4, 8, &INTEGER),
        ("cvtps2pd", PackedConversion::PsToPd, 4, 8, &SINGLE),
        ("cvtpd2ps", PackedConversion::PdToPs, 8, 4, &DOUBLE),
        ("cvtps2dq", PackedConversion::PsToDq, 4, 4, &SINGLE),
        ("cvttps2dq", PackedConversion::TruncatePsToDq, 4, 4, &SINGLE),
        ("cvtpd2dq", PackedConversion::PdToDq, 8, 4, &DOUBLE),
        ("cvttpd2dq", PackedConversion::TruncatePdToDq, 8, 4, &DOUBLE),
    ] {
        for (vex, width) in [(false, 16), (true, 16), (true, 32)] {
            let lanes = width / usize::max(source_lane_bytes, result_lane_bytes);
            let source_bytes = lanes * source_lane_bytes;
            let source_offset = if !vex && source_bytes == 16 { 64 } else { 65 };
            let mut packets = Vec::new();
            for case in 0..values.len() {
                for rounding in 0u32..4 {
                    for mode in [0, 0x0040, 0x8000, 0x8040] {
                        let mut packet: Vec<u8> = (0..116).map(|byte| 0x40 + byte).collect();
                        for lane in 0..lanes {
                            let index = if case % 8 == 0 { case } else { case + 7 * lane };
                            let value = values[index % values.len()].to_le_bytes();
                            let start = source_offset + lane * source_lane_bytes;
                            packet[start..start + source_lane_bytes]
                                .copy_from_slice(&value[..source_lane_bytes]);
                        }
                        let sticky = if case % 4 == 0 { 0x04 } else { 0 };
                        let mxcsr = 0x1f80 | mode | (rounding << 13) | sticky;
                        packet[112..116].copy_from_slice(&mxcsr.to_le_bytes());
                        packets.push(packet);
                    }
                }
            }
            shapes.push(Shape {
                name: if vex {
                    format!("v{name}{}", width * 8)
                } else {
                    name.into()
                },
                conversion,
                lanes,
                source_bytes,
                result_bytes: lanes * result_lane_bytes,
                source_offset,
                vex,
            });
            input_sets.push(packets);
        }
    }
    let forms: Vec<_> = shapes
        .iter()
        .enumerate()
        .flat_map(|(index, shape)| {
            [(false, "reg"), (true, "mem")]
                .map(|(memory, suffix)| (format!("{}_{suffix}", shape.name), index, memory))
        })
        .collect();
    assert_eq!(forms.len(), 48);
    let names: Vec<_> = forms.iter().map(|(name, ..)| name.as_str()).collect();
    let scratch = new_scratch();
    let fixture = build_masm_fixture("ir_packed_conversions", &names, &scratch);
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
    let exports = snapshot
        .pe_metadata(Cancellation::NEVER)
        .unwrap()
        .exports
        .unwrap();
    let input = scratch.join("native-inputs.json");
    fs::write(&input, serde_json::to_vec(&(&forms, &input_sets)).unwrap()).unwrap();
    let observe = |binary: &Path| {
        let python = env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into());
        let report = checked_output(
            Command::new(python)
                .args([
                    "-I",
                    "-c",
                    r#"
import ctypes, json, sys

dll = ctypes.WinDLL(sys.argv[1])
with open(sys.argv[2], encoding='utf-8') as file:
    forms, input_sets = json.load(file)
source = ctypes.create_string_buffer(116 + 15)
aligned_source = (ctypes.addressof(source) + 15) & ~15
results = {}
for name, index, _ in forms:
    function = getattr(dll, name)
    function.argtypes = (ctypes.c_void_p, ctypes.c_void_p)
    function.restype = None
    observations = []
    for data in input_sets[index]:
        ctypes.memmove(aligned_source, bytes(data), len(data))
        output = (ctypes.c_ubyte * 48)(*([0xa5] * 48))
        function(output, aligned_source)
        observations.append(list(output))
    results[name] = observations
print(json.dumps(results))
"#,
                ])
                .arg(binary)
                .arg(&input),
        );
        serde_json::from_slice::<std::collections::BTreeMap<String, Vec<Vec<u8>>>>(&report.stdout)
            .unwrap()
    };
    let native = if std::is_x86_feature_detected!("avx") {
        observe(&fixture)
    } else {
        eprintln!("NOT RUN: native packed conversion records (AVX unavailable)");
        std::collections::BTreeMap::new()
    };
    let mut comparisons = 0;
    let mut c_units = Vec::new();
    for (name, shape_index, memory) in forms {
        let shape = &shapes[shape_index];
        let entry = exports
            .entries
            .iter()
            .find(|entry| entry.names.iter().any(|export| export.text == name))
            .unwrap()
            .target_rva;
        let ir = snapshot.lift_ir(u64::from(entry), 64).unwrap();
        let ast = leaf_ast(&snapshot, &ir);
        assert!(ir.warnings.is_empty(), "{name}: {:?}", ir.warnings);
        let mut conversions = ir
            .instructions
            .iter()
            .filter_map(|row| match row.operation {
                Operation::PackedConvert {
                    destination,
                    source,
                    conversion,
                    lanes,
                    vex,
                } => Some((destination, source, conversion, lanes, vex)),
                _ => None,
            });
        let (destination, source, conversion, lanes, vex) = conversions.next().expect(&name);
        assert_eq!(
            (destination, conversion, usize::from(lanes), vex),
            (Xmm::Xmm0, shape.conversion, shape.lanes, shape.vex),
            "{name}"
        );
        assert!(conversions.next().is_none(), "{name}");
        if memory {
            let PackedLocation::Memory { address } = source else {
                panic!("expected memory in {name}")
            };
            assert_eq!(
                (address.base, address.displacement),
                (Some(Gpr::Rdx), shape.source_offset as u64),
                "{name}"
            );
        } else {
            assert_eq!(
                source,
                PackedLocation::Register {
                    register: Xmm::Xmm2
                },
                "{name}"
            );
        }
        c_units.push(rendered_fixture_unit(&snapshot, u64::from(entry), &name));
        let Some(observed) = native.get(&name) else {
            continue;
        };
        let packets = &input_sets[shape_index];
        assert_eq!(packets.len(), observed.len());
        for (index, (packet, actual)) in packets.iter().zip(observed).enumerate() {
            let written_bytes = if vex { 32 } else { 16 };
            assert!(
                actual[shape.result_bytes..written_bytes]
                    .iter()
                    .all(|&byte| byte == 0),
                "{name}[{index}]"
            );
            if !vex {
                assert_eq!(&actual[16..32], &packet[16..32], "{name}[{index}]");
            }
            assert_eq!(&actual[36..40], &[1, 0, 1, 0xa5], "{name}[{index}]");
            assert_eq!(&actual[40..44], &actual[44..48], "{name}[{index}]");

            let split = shape.source_offset + shape.source_bytes / 2;
            // Keep the operand split across adjacent mappings and leave an
            // unmapped gap immediately after its last accessible byte.
            let source_end = shape.source_offset + if memory { shape.source_bytes } else { 32 };
            let state = || {
                let mut model = Machine::default();
                model
                    .map_memory(STACK, 0x30_0000u64.to_le_bytes().to_vec(), false)
                    .unwrap();
                model
                    .map_memory(INPUT, packet[..split].to_vec(), false)
                    .unwrap();
                model
                    .map_memory(
                        INPUT + split as u64,
                        packet[split..source_end].to_vec(),
                        false,
                    )
                    .unwrap();
                model
                    .map_memory(INPUT + 112, packet[112..116].to_vec(), false)
                    .unwrap();
                model.map_memory(OUTPUT, vec![0xa5; 48], true).unwrap();
                model.set_register(Gpr::Rsp, STACK);
                model.set_register(Gpr::Rdx, INPUT);
                model.set_register(Gpr::Rcx, OUTPUT);
                model.set_mxcsr(u16::from_le_bytes(actual[40..42].try_into().unwrap()));
                model
            };
            let result = compare_leaf(&ast, &ir, 64, state)
                .unwrap_or_else(|error| panic!("{name}[{index}]: {error}"))
                .machine;
            let found: Vec<_> = (0..48)
                .map(|byte| result.read_memory(OUTPUT + byte, Width::W8).unwrap() as u8)
                .collect();
            assert_eq!(&found, actual, "{name}[{index}]");
            comparisons += 1;
        }
    }
    if !native.is_empty() {
        assert_eq!(comparisons, 24_576);
        println!(
            "48 packed conversion forms matched {comparisons} native destination, flags, and MXCSR records"
        );
        for (level, rebuilt) in build_vector_float_replays(&scratch, &c_units) {
            assert_vector_records(&observe(&rebuilt), &native, level);
            println!(
                "48 packed conversion exports at {level}: {comparisons} recompiled C comparisons"
            );
        }
    }
}

#[test]
#[ignore = "requires the MSVC x64 assembler, F16C, and Windows Python"]
fn win64_f16c_matches_masm() {
    use aletheia_core::cancellation::Cancellation;
    use aletheia_core::ir::{F16Rounding, PackedLocation, VectorWidth, Xmm};

    const STACK: u64 = 0x8000;
    const INPUT: u64 = 0xa000;
    const OUTPUT: u64 = 0x9000;
    const INPUT_BYTES: usize = 116;
    const OUTPUT_BYTES: usize = 80;
    const SOURCE: usize = 65;
    const DESTINATION: usize = 49;
    const HALF: [u32; 32] = [
        0, 0x8000, 1, 0x8001, 0x03ff, 0x83ff, 0x0400, 0x8400, 0x3c00, 0xbc00, 0x3c01, 0xbc01,
        0x3555, 0xb555, 0x4000, 0xc000, 0x7bff, 0xfbff, 0x7c00, 0xfc00, 0x7e00, 0xfe00, 0x7fff,
        0xffff, 0x7c01, 0xfc01, 0x7dff, 0xfdff, 0x0200, 0x8200, 0x1000, 0x9000,
    ];
    const SINGLE: [u32; 40] = [
        0,
        0x8000_0000,
        1,
        0x8000_0001,
        0x007f_ffff,
        0x807f_ffff,
        0x0080_0000,
        0x8080_0000,
        0x32ff_ffff,
        0x3300_0000,
        0x3300_0001,
        0xb300_0000,
        0x3380_0000,
        0xb380_0000,
        0x387f_c000,
        0x387f_e000,
        0x3880_0000,
        0xb87f_e000,
        0x3f80_0000,
        0xbf80_0000,
        0x3f80_0fff,
        0x3f80_1000,
        0x3f80_1001,
        0xbf80_1000,
        0x3f80_3000,
        0x477f_e000,
        0x477f_efff,
        0x477f_f000,
        0x477f_f001,
        0x4780_0000,
        0xc77f_f000,
        0x7f7f_ffff,
        0xff7f_ffff,
        0x7f80_0000,
        0xff80_0000,
        0x7fc0_1234,
        0xffe5_4321,
        0x7f80_0001,
        0xff81_2345,
        0x7fbf_ffff,
    ];

    fn packet(
        lanes: usize,
        lane_bytes: usize,
        mxcsr: u32,
        value: impl Fn(usize) -> u32,
    ) -> [u8; INPUT_BYTES] {
        let mut bytes = std::array::from_fn(|index| 0x40 + index as u8);
        for lane in 0..lanes {
            let start = SOURCE + lane * lane_bytes;
            bytes[start..start + lane_bytes]
                .copy_from_slice(&value(lane).to_le_bytes()[..lane_bytes]);
        }
        bytes[112..116].copy_from_slice(&mxcsr.to_le_bytes());
        bytes
    }

    let mut forms = Vec::new();
    let mut input_sets = Vec::new();
    for (width, lanes) in [(128, 4), (256, 8)] {
        for widen in [true, false] {
            let lane_bytes = if widen { 2 } else { 4 };
            let values: &[u32] = if widen { &HALF } else { &SINGLE };
            let mut packets = Vec::new();
            if widen {
                for first in (0..=u16::MAX as u32).step_by(lanes) {
                    packets.push(packet(lanes, 2, 0x1f80, |lane| first + lane as u32));
                }
            }
            for case in 0..values.len() {
                for rc in 0..4 {
                    for mode in [0, 0x40, 0x8000, 0x8040] {
                        let sticky = if case % 4 == 0 { 0x04 } else { 0 };
                        let mxcsr = 0x1f80 | (rc << 13) | mode | sticky;
                        packets.push(packet(lanes, lane_bytes, mxcsr, |lane| {
                            let at = if case % 8 == 0 { case } else { case + 7 * lane };
                            values[at % values.len()]
                        }));
                    }
                }
            }
            let index = input_sets.len();
            input_sets.push(packets);
            for imm in 0..if widen { 1 } else { 8 } {
                let prefix = if widen {
                    format!("vcvtph2ps{width}")
                } else {
                    format!("vcvtps2ph{width}_i{imm}")
                };
                for (memory, suffix) in [(false, "reg"), (true, "mem")] {
                    forms.push((
                        format!("{prefix}_{suffix}"),
                        index,
                        widen,
                        lanes,
                        memory,
                        imm,
                    ));
                }
            }
        }
    }
    assert_eq!(forms.len(), 36);
    let names: Vec<_> = forms.iter().map(|(name, ..)| name.as_str()).collect();
    let scratch = new_scratch();
    let fixture = build_masm_fixture("ir_f16c", &names, &scratch);
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
    let exports = snapshot
        .pe_metadata(Cancellation::NEVER)
        .unwrap()
        .exports
        .unwrap();
    let input = scratch.join("native-forms.json");
    fs::write(&input, serde_json::to_vec(&forms).unwrap()).unwrap();
    for (index, packets) in input_sets.iter().enumerate() {
        let data: Vec<_> = packets.iter().flatten().copied().collect();
        fs::write(scratch.join(format!("native-input-{index}.bin")), data).unwrap();
    }
    let observe = |binary: &Path| {
        let python = env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into());
        checked_output(
            Command::new(python)
                .args([
                    "-I",
                    "-c",
                    r#"
import ctypes, json, pathlib, sys

dll = ctypes.WinDLL(sys.argv[1])
manifest = pathlib.Path(sys.argv[2])
forms = json.loads(manifest.read_text(encoding='utf-8'))
inputs = [(manifest.parent / f'native-input-{index}.bin').read_bytes() for index in range(4)]
output = ctypes.create_string_buffer(80)
source = ctypes.create_string_buffer(116)
initial = b'\xa5' * 80
results = bytearray()
for name, index, *_ in forms:
    function = getattr(dll, name)
    function.argtypes = (ctypes.c_void_p, ctypes.c_void_p)
    function.restype = None
    data = inputs[index]
    for start in range(0, len(data), 116):
        ctypes.memmove(source, data[start:start + 116], 116)
        ctypes.memmove(output, initial, 80)
        function(output, source)
        results.extend(output.raw)
sys.stdout.buffer.write(results)
"#,
                ])
                .arg(binary)
                .arg(&input),
        )
        .stdout
    };
    let native = if std::is_x86_feature_detected!("avx") && std::is_x86_feature_detected!("f16c") {
        Some(observe(&fixture))
    } else {
        eprintln!("NOT RUN: native F16C records (AVX or F16C unavailable)");
        None
    };
    let mut observations = native.as_ref().map(|bytes| {
        let (records, remainder) = bytes.as_chunks::<OUTPUT_BYTES>();
        assert!(remainder.is_empty());
        records.iter()
    });
    let mut comparisons = 0;
    let mut c_units = Vec::new();
    for &(ref name, index, widen, lanes, memory, imm) in &forms {
        let entry = exports
            .entries
            .iter()
            .find(|entry| entry.names.iter().any(|export| &export.text == name))
            .unwrap()
            .target_rva;
        let ir = snapshot.lift_ir(u64::from(entry), 64).unwrap();
        let ast = leaf_ast(&snapshot, &ir);
        assert!(ir.warnings.is_empty(), "{name}: {:?}", ir.warnings);
        let mut conversions = ir
            .instructions
            .iter()
            .map(|row| &row.operation)
            .filter(|op| matches!(op, Operation::WidenF16 { .. } | Operation::NarrowF16 { .. }));
        let width = if lanes == 4 {
            VectorWidth::W128
        } else {
            VectorWidth::W256
        };
        let register = |register| PackedLocation::Register { register };
        let check_location = |location, expected, base, displacement| {
            if memory {
                let PackedLocation::Memory { address } = location else {
                    panic!("expected memory in {name}");
                };
                assert_eq!(
                    (address.base, address.displacement),
                    (Some(base), displacement),
                    "{name}"
                );
            } else {
                assert_eq!(location, register(expected), "{name}");
            }
        };
        match *conversions.next().expect(name) {
            Operation::WidenF16 {
                destination,
                source,
                width: actual,
            } if widen => {
                assert_eq!((destination, actual), (Xmm::Xmm0, width), "{name}");
                check_location(source, Xmm::Xmm2, Gpr::Rdx, SOURCE as u64);
            }
            Operation::NarrowF16 {
                destination,
                source,
                width: actual,
                rounding,
            } if !widen => {
                let expected = [
                    F16Rounding::NearestEven,
                    F16Rounding::Down,
                    F16Rounding::Up,
                    F16Rounding::TowardZero,
                ];
                assert_eq!(
                    (source, actual, rounding),
                    (
                        Xmm::Xmm2,
                        width,
                        expected.get(imm).copied().unwrap_or(F16Rounding::Mxcsr)
                    ),
                    "{name}"
                );
                check_location(destination, Xmm::Xmm0, Gpr::Rcx, DESTINATION as u64);
            }
            ref op => panic!("{name}: unexpected conversion {op:?}"),
        }
        assert!(conversions.next().is_none(), "{name}");

        c_units.push(rendered_fixture_unit(&snapshot, u64::from(entry), name));
        let Some(observations) = observations.as_mut() else {
            continue;
        };
        for (case, packet) in input_sets[index].iter().enumerate() {
            let actual = observations.next().expect(name);
            let result_bytes = lanes * if widen { 4 } else { 2 };
            if !widen && memory {
                assert_eq!(&actual[..32], &packet[..32], "{name}[{case}]");
                assert_eq!(actual[DESTINATION - 1], 0xa5, "{name}[{case}]");
                assert!(
                    actual[DESTINATION + result_bytes..]
                        .iter()
                        .all(|&byte| byte == 0xa5),
                    "{name}[{case}]"
                );
            } else {
                assert!(
                    actual[result_bytes..32].iter().all(|&byte| byte == 0),
                    "{name}[{case}]"
                );
                assert!(
                    actual[48..].iter().all(|&byte| byte == 0xa5),
                    "{name}[{case}]"
                );
            }
            assert_eq!(&actual[36..40], &[1, 0, 1, 0xa5], "{name}[{case}]");
            assert_eq!(&actual[40..44], &actual[44..48], "{name}[{case}]");

            let source_bytes = if widen && memory { lanes * 2 } else { 32 };
            let split = SOURCE + source_bytes / 2;
            let state = || {
                let mut model = Machine::default();
                model
                    .map_memory(STACK, 0x30_0000u64.to_le_bytes().to_vec(), false)
                    .unwrap();
                model
                    .map_memory(INPUT, packet[..split].to_vec(), false)
                    .unwrap();
                model
                    .map_memory(
                        INPUT + split as u64,
                        packet[split..SOURCE + source_bytes].to_vec(),
                        false,
                    )
                    .unwrap();
                model
                    .map_memory(INPUT + 112, packet[112..].to_vec(), false)
                    .unwrap();
                if !widen && memory {
                    let end = DESTINATION + result_bytes;
                    model
                        .map_memory(OUTPUT, vec![0xa5; DESTINATION - 1], true)
                        .unwrap();
                    model
                        .map_memory(OUTPUT + (DESTINATION - 1) as u64, vec![0xa5], false)
                        .unwrap();
                    model
                        .map_memory(
                            OUTPUT + DESTINATION as u64,
                            vec![0xa5; result_bytes / 2],
                            true,
                        )
                        .unwrap();
                    model
                        .map_memory(
                            OUTPUT + (DESTINATION + result_bytes / 2) as u64,
                            vec![0xa5; result_bytes / 2],
                            true,
                        )
                        .unwrap();
                    model
                        .map_memory(OUTPUT + end as u64, vec![0xa5; OUTPUT_BYTES - end], false)
                        .unwrap();
                } else {
                    model
                        .map_memory(OUTPUT, vec![0xa5; OUTPUT_BYTES], true)
                        .unwrap();
                }
                model.set_register(Gpr::Rsp, STACK);
                model.set_register(Gpr::Rdx, INPUT);
                model.set_register(Gpr::Rcx, OUTPUT);
                model.set_mxcsr(u16::from_le_bytes(actual[40..42].try_into().unwrap()));
                model
            };
            let result = compare_leaf(&ast, &ir, 64, state)
                .unwrap_or_else(|error| panic!("{name}[{case}]: {error}"))
                .machine;
            let found: [u8; OUTPUT_BYTES] = std::array::from_fn(|byte| {
                result.read_memory(OUTPUT + byte as u64, Width::W8).unwrap() as u8
            });
            assert_eq!(found.as_slice(), actual, "{name}[{case}]");
            comparisons += 1;
        }
    }
    if let Some(mut observations) = observations {
        assert!(observations.next().is_none());
        assert_eq!(comparisons, 71_680);
        println!(
            "36 F16C forms matched {comparisons} native destination, flags, and MXCSR records"
        );
        let (expected, remainder) = native.as_ref().unwrap().as_chunks::<OUTPUT_BYTES>();
        assert!(remainder.is_empty());
        for (level, rebuilt) in build_vector_float_replays(&scratch, &c_units) {
            let observed = observe(&rebuilt);
            let (actual, remainder) = observed.as_chunks::<OUTPUT_BYTES>();
            assert!(remainder.is_empty());
            assert_eq!(actual.len(), expected.len());
            let mut actual = actual.iter();
            let mut expected = expected.iter();
            for (name, index, ..) in &forms {
                for case in 0..input_sets[*index].len() {
                    assert_eq!(
                        actual.next(),
                        expected.next(),
                        "{name} at {level}, case {case}"
                    );
                }
            }
            println!("36 F16C exports at {level}: {comparisons} recompiled C comparisons");
        }
    }
}

#[test]
#[ignore = "requires the MSVC x64 assembler, AVX, and Windows Python"]
fn win64_float_estimates_match_masm() {
    use aletheia_core::cancellation::Cancellation;
    use aletheia_core::ir::{FloatEstimate, PackedLocation, VectorWidth, Xmm};

    const STACK: u64 = 0x8000;
    const INPUT: u64 = 0xa000;
    const OUTPUT: u64 = 0x9000;
    const INPUT_BYTES: usize = 116;
    const OUTPUT_BYTES: usize = 48;
    const RANDOM_CASES: usize = 128;
    const PROVABLE: [u32; 8] = [
        0,
        0x8000_0000,
        1,
        0x807f_ffff,
        0x7f80_0000,
        0xff80_0000,
        0x7f80_0001,
        0xffc1_2345,
    ];
    const CURATED: &[u32] = &[
        0,
        0x8000_0000,
        1,
        0x8000_0001,
        0x007f_ffff,
        0x807f_ffff,
        0x0080_0000,
        0x8080_0000,
        0x0080_0001,
        0x8080_0001,
        0x3f7f_ffff,
        0x3f80_0000,
        0x3f80_0001,
        0xbf80_0000,
        0x4000_0000,
        0xc000_0000,
        0x4040_0000,
        0xc040_0000,
        0x3eaa_aaab,
        0xbeaa_aaab,
        0x4b00_0000,
        0xcb00_0000,
        0x7e7f_e000,
        0x7e7f_ffff,
        0x7e80_0000,
        0x7e80_0001,
        0x7e80_1000,
        0x7f00_0000,
        0xfe7f_ffff,
        0xfe80_0000,
        0xfe80_0001,
        0x7f7f_ffff,
        0xff7f_ffff,
        0x7f80_0000,
        0xff80_0000,
        0x7f80_0001,
        0xff81_2345,
        0x7fc1_2345,
        0xffc1_2345,
        0x7fff_ffff,
        0xffff_ffff,
    ];

    fn packet(
        offset: usize,
        lanes: usize,
        mxcsr: u32,
        mut value: impl FnMut(usize) -> u32,
    ) -> [u8; INPUT_BYTES] {
        let mut data = std::array::from_fn(|index| 0x40 + index as u8);
        for lane in 0..lanes {
            let start = offset + lane * 4;
            data[start..start + 4].copy_from_slice(&value(lane).to_le_bytes());
        }
        data[112..116].copy_from_slice(&mxcsr.to_le_bytes());
        data
    }

    fn estimate_machine(
        packet: &[u8; INPUT_BYTES],
        base: u64,
        source_offset: usize,
        lanes: usize,
        memory: bool,
        saved_mxcsr: u16,
    ) -> Machine {
        let source_bytes = if memory { lanes * 4 } else { 32 };
        // Packed inputs may cross adjacent mappings. Leave a gap after the actual input width.
        let split = source_offset
            + if memory && lanes == 1 {
                0
            } else {
                source_bytes / 2
            };
        let mut model = Machine::default();
        model
            .map_memory(STACK, 0x30_0000u64.to_le_bytes().to_vec(), false)
            .unwrap();
        model
            .map_memory(base, packet[..split].to_vec(), false)
            .unwrap();
        model
            .map_memory(
                base + split as u64,
                packet[split..source_offset + source_bytes].to_vec(),
                false,
            )
            .unwrap();
        model
            .map_memory(base + 112, packet[112..].to_vec(), false)
            .unwrap();
        model
            .map_memory(OUTPUT, vec![0xa5; OUTPUT_BYTES], true)
            .unwrap();
        model.set_register(Gpr::Rsp, STACK);
        model.set_register(Gpr::Rdx, base);
        model.set_register(Gpr::Rcx, OUTPUT);
        model.set_mxcsr(saved_mxcsr);
        model
    }

    fn output(machine: &Machine) -> [u8; OUTPUT_BYTES] {
        std::array::from_fn(|byte| {
            machine
                .read_memory(OUTPUT + byte as u64, Width::W8)
                .unwrap() as u8
        })
    }

    let groups = [(1, 65), (4, 64), (4, 65), (8, 65)];
    let mut inputs = Vec::new();
    for (lanes, offset) in groups {
        let uncertain_lane = if lanes == 1 { 0 } else { 2 };
        let mut cases = vec![
            packet(offset, lanes, 0x9fc0, |lane| PROVABLE[lane]),
            packet(offset, lanes, 0x1f80, |lane| {
                if lane == uncertain_lane {
                    0x3f80_0000
                } else {
                    PROVABLE[lane]
                }
            }),
        ];
        for case in 0..CURATED.len() {
            for rc in 0..4 {
                for denormals in [0, 0x40, 0x8000, 0x8040] {
                    // Test unmasked exceptions and a fully masked configuration with sticky bits.
                    for flags in [0, 0x1f95] {
                        let mxcsr = flags | denormals | (rc << 13);
                        cases.push(packet(offset, lanes, mxcsr, |lane| {
                            CURATED[(case + 7 * lane) % CURATED.len()]
                        }));
                    }
                }
            }
        }
        let mut state = 0x7184_e933u32;
        for case in 0..RANDOM_CASES as u32 {
            let mxcsr = 0x1f80 | ((case & 3) << 13);
            cases.push(packet(offset, lanes, mxcsr, |_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                state
            }));
        }
        inputs.push(cases);
    }

    let mut forms = Vec::new();
    for (name, group, square_root, vex) in [
        ("rcpss", 0, false, false),
        ("rsqrtss", 0, true, false),
        ("rcpps128", 1, false, false),
        ("rsqrtps128", 1, true, false),
        ("vrcpss", 0, false, true),
        ("vrsqrtss", 0, true, true),
        ("vrcpps128", 2, false, true),
        ("vrsqrtps128", 2, true, true),
        ("vrcpps256", 3, false, true),
        ("vrsqrtps256", 3, true, true),
    ] {
        for (suffix, memory) in [("reg", false), ("mem", true)] {
            forms.push((format!("{name}_{suffix}"), group, square_root, vex, memory));
        }
    }
    assert_eq!(forms.len(), 20);
    let names: Vec<_> = forms.iter().map(|(name, ..)| name.as_str()).collect();
    let scratch = new_scratch();
    let fixture = build_masm_fixture("ir_float_estimates", &names, &scratch);
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
    let exports = snapshot
        .pe_metadata(Cancellation::NEVER)
        .unwrap()
        .exports
        .unwrap();
    let input = scratch.join("native-forms.json");
    fs::write(&input, serde_json::to_vec(&forms).unwrap()).unwrap();
    for (index, cases) in inputs.iter().enumerate() {
        let data: Vec<_> = cases.iter().flatten().copied().collect();
        fs::write(scratch.join(format!("native-input-{index}.bin")), data).unwrap();
    }
    let observe = |binary: &Path| {
        let python = env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into());
        checked_output(
            Command::new(python)
                .args([
                    "-I",
                    "-c",
                    r#"
import ctypes, json, pathlib, sys

dll = ctypes.WinDLL(sys.argv[1])
manifest = pathlib.Path(sys.argv[2])
forms = json.loads(manifest.read_text(encoding='utf-8'))
inputs = [(manifest.parent / f'native-input-{index}.bin').read_bytes() for index in range(4)]
output = ctypes.create_string_buffer(48)
source_storage = ctypes.create_string_buffer(116 + 15)
source = (ctypes.addressof(source_storage) + 15) & ~15
initial = b'\xa5' * 48
results = bytearray()
for name, index, *_ in forms:
    function = getattr(dll, name)
    function.argtypes = (ctypes.c_void_p, ctypes.c_void_p)
    function.restype = None
    data = inputs[index]
    for start in range(0, len(data), 116):
        ctypes.memmove(source, data[start:start + 116], 116)
        ctypes.memmove(output, initial, 48)
        function(output, source)
        results.extend(output.raw)
sys.stdout.buffer.write(results)
"#,
                ])
                .arg(binary)
                .arg(&input),
        )
        .stdout
    };
    let native = if std::is_x86_feature_detected!("avx") {
        Some(observe(&fixture))
    } else {
        eprintln!("NOT RUN: native estimate records (AVX is unavailable for register capture)");
        None
    };
    let mut observations = native.as_ref().map(|bytes| {
        let (records, remainder) = bytes.as_chunks::<OUTPUT_BYTES>();
        assert!(remainder.is_empty());
        records.iter()
    });
    let mut comparisons = 0;
    let mut c_units = Vec::new();
    for &(ref name, index, square_root, vex, memory) in &forms {
        let (lanes, offset) = groups[index];
        let expected_width = match lanes {
            1 => None,
            4 => Some(VectorWidth::W128),
            8 => Some(VectorWidth::W256),
            _ => unreachable!(),
        };
        let expected_operation = if square_root {
            FloatEstimate::ReciprocalSquareRoot
        } else {
            FloatEstimate::Reciprocal
        };
        let expected_merge = (vex && lanes == 1).then_some(Xmm::Xmm1);
        let entry = exports
            .entries
            .iter()
            .find(|entry| entry.names.iter().any(|export| &export.text == name))
            .unwrap()
            .target_rva;
        let ir = snapshot.lift_ir(u64::from(entry), 64).unwrap();
        assert!(ir.warnings.is_empty(), "{name}: {:?}", ir.warnings);
        let mut estimates = ir
            .instructions
            .iter()
            .filter(|row| matches!(row.operation, Operation::EstimateFloat { .. }));
        let ast = leaf_ast(&snapshot, &ir);
        let row = estimates.next().expect(name);
        assert!(estimates.next().is_none(), "{name}");
        let Operation::EstimateFloat {
            destination,
            source,
            operation,
            vector_width,
            merge,
            vex: actual_vex,
        } = row.operation
        else {
            unreachable!();
        };
        assert_eq!(
            (destination, operation, vector_width, merge, actual_vex),
            (
                Xmm::Xmm0,
                expected_operation,
                expected_width,
                expected_merge,
                vex
            ),
            "{name}"
        );
        if memory {
            let PackedLocation::Memory { address } = source else {
                panic!("expected memory in {name}")
            };
            assert_eq!(
                (address.base, address.displacement),
                (Some(Gpr::Rdx), offset as u64),
                "{name}"
            );
        } else {
            assert_eq!(
                source,
                PackedLocation::Register {
                    register: Xmm::Xmm2
                },
                "{name}"
            );
        }
        let cases = &inputs[index];
        let uncertain_lane = if lanes == 1 { 0 } else { 2 };
        assert!(
            matches!(
                compare_leaf(&ast, &ir, 64, || {
                    estimate_machine(&cases[1], INPUT, offset, lanes, memory, 0x1f80)
                }),
                Err(EvalError::ApproximateFloatEstimate { va, operation, lane })
                    if va == row.source.va && operation == expected_operation && lane == uncertain_lane
            ),
            "{name}"
        );
        if !vex && memory && lanes == 4 {
            assert!(
                matches!(
                    compare_leaf(&ast, &ir, 64, || {
                        estimate_machine(&cases[0], INPUT + 1, offset, lanes, memory, 0x1f80)
                    }),
                    Err(EvalError::MisalignedMemory { .. })
                ),
                "{name}"
            );
        }

        c_units.push(rendered_fixture_unit(&snapshot, u64::from(entry), name));
        let Some(observations) = observations.as_mut() else {
            continue;
        };
        for (case, packet) in cases.iter().enumerate() {
            let actual = observations.next().expect(name);
            let saved_mxcsr = u16::from_le_bytes(actual[40..42].try_into().unwrap());
            assert_eq!(&actual[32..36], &packet[112..116], "{name}[{case}]");
            assert_eq!(&actual[36..40], &[1, 0, 1, 0xa5], "{name}[{case}]");
            assert_eq!(&actual[40..44], &actual[44..48], "{name}[{case}]");
            if !vex {
                assert_eq!(
                    &actual[lanes * 4..32],
                    &packet[lanes * 4..32],
                    "{name}[{case}]"
                );
            } else if lanes < 8 {
                assert_eq!(&actual[16..32], &[0; 16], "{name}[{case}]");
                if lanes == 1 {
                    assert_eq!(&actual[4..16], &packet[36..48], "{name}[{case}]");
                }
            }

            if case == 0 {
                let documented = compare_leaf(&ast, &ir, 64, || {
                    estimate_machine(packet, INPUT, offset, lanes, memory, saved_mxcsr)
                })
                .unwrap_or_else(|error| panic!("{name} documented cases: {error}"));
                assert_eq!(
                    output(&documented.machine).as_slice(),
                    actual,
                    "{name} documented cases"
                );
            }
            let found = compare_leaf(&ast, &ir, 64, || {
                let mut model = estimate_machine(packet, INPUT, offset, lanes, memory, saved_mxcsr);
                model.enable_host_float_estimates();
                model
            })
            .unwrap_or_else(|error| panic!("{name}[{case}]: {error}"));
            assert_eq!(output(&found.machine).as_slice(), actual, "{name}[{case}]");
            comparisons += 1;
        }
    }
    if let Some(mut observations) = observations {
        assert!(observations.next().is_none());
        assert_eq!(comparisons, 20 * (2 + CURATED.len() * 32 + RANDOM_CASES));
        println!(
            "20 estimate forms matched {comparisons} native destinations, flags, and MXCSR records"
        );
        let (expected, remainder) = native.as_ref().unwrap().as_chunks::<OUTPUT_BYTES>();
        assert!(remainder.is_empty());
        for (level, rebuilt) in build_vector_float_replays(&scratch, &c_units) {
            let observed = observe(&rebuilt);
            assert_eq!(observed.len(), comparisons * OUTPUT_BYTES);
            let (actual, remainder) = observed.as_chunks::<OUTPUT_BYTES>();
            assert!(remainder.is_empty());
            let mut actual = actual.iter();
            let mut expected = expected.iter();
            for (name, group, ..) in &forms {
                for case in 0..inputs[*group].len() {
                    assert_eq!(
                        actual.next(),
                        expected.next(),
                        "{name} at {level}, case {case}"
                    );
                }
            }
            println!("20 estimate exports at {level}: {comparisons} recompiled C comparisons");
        }
    }
}

#[test]
#[ignore = "requires MSVC x64 MASM; AVX-512F adds native comparisons"]
fn win64_unsigned_scalar_conversions_match_masm() {
    use aletheia_core::cancellation::Cancellation;
    use aletheia_core::ir::{
        EmbeddedRounding, FloatToUnsignedRounding, Location, Register, RegisterPart,
        ScalarLocation, ScalarWidth, Xmm,
    };

    const STACK: u64 = 0x8000;
    const OUTPUT: u64 = 0x9000;
    const INPUT: u64 = 0xa000;
    const SAVED_MXCSR: u16 = 0x9fc0;
    const INVALID: u16 = 0x01;
    const PRECISION: u16 = 0x20;
    const CONTROLS: [u16; 16] = [
        0x1f80, 0x3f80, 0x5f80, 0x7f80, 0x1fc0, 0x3fc0, 0x5fc0, 0x7fc0, 0x1f00, 0x0f80, 0x0f00,
        0x0f40, 0x3f00, 0x5f00, 0x7f00, 0x1f85,
    ];
    const UINTS: &[u64] = &[
        0,
        1,
        2,
        3,
        0x00ff_ffff,
        0x0100_0000,
        0x0100_0001,
        0x0100_0003,
        0x7fff_fffe,
        0x7fff_ffff,
        0x8000_0000,
        0x8000_0001,
        0xffff_ff00,
        0xffff_fffe,
        0xffff_ffff,
        0x1_0000_0000,
        0x1_0000_0001,
        0x001f_ffff_ffff_ffff,
        0x0020_0000_0000_0000,
        0x0020_0000_0000_0001,
        0x0020_0000_0000_0003,
        0x7fff_ffff_ffff_ffff,
        0x8000_0000_0000_0000,
        0x8000_0000_0000_0001,
        u64::MAX - 1024,
        u64::MAX - 1,
        u64::MAX,
    ];
    const SINGLES: &[u64] = &[
        0,
        0x8000_0000,
        1,
        0x8000_0001,
        0x007f_ffff,
        0x807f_ffff,
        0x0080_0000,
        0x8080_0000,
        0x3eff_ffff,
        0xbeff_ffff,
        0x3f00_0000,
        0xbf00_0000,
        0x3f40_0000,
        0xbf40_0000,
        0x3f7f_ffff,
        0xbf7f_ffff,
        0x3f80_0000,
        0xbf80_0000,
        0x3fc0_0000,
        0xbfc0_0000,
        0x4020_0000,
        0xc020_0000,
        0x4f00_0000,
        0x4f7f_ffff,
        0x4f80_0000,
        0x4f80_0001,
        0x5f00_0000,
        0x5f7f_ffff,
        0x5f80_0000,
        0x5f80_0001,
        0x7f7f_ffff,
        0xff7f_ffff,
        0x7f80_0000,
        0xff80_0000,
        0x7f80_0001,
        0x7fc0_0001,
        0xff80_0001,
        0xffc0_0001,
    ];
    const DOUBLES: &[u64] = &[
        0,
        0x8000_0000_0000_0000,
        1,
        0x8000_0000_0000_0001,
        0x000f_ffff_ffff_ffff,
        0x800f_ffff_ffff_ffff,
        0x0010_0000_0000_0000,
        0x8010_0000_0000_0000,
        0x3fdf_ffff_ffff_ffff,
        0xbfdf_ffff_ffff_ffff,
        0x3fe0_0000_0000_0000,
        0xbfe0_0000_0000_0000,
        0x3fe8_0000_0000_0000,
        0xbfe8_0000_0000_0000,
        0x3fef_ffff_ffff_ffff,
        0xbfef_ffff_ffff_ffff,
        0x3ff0_0000_0000_0000,
        0xbff0_0000_0000_0000,
        0x3ff8_0000_0000_0000,
        0xbff8_0000_0000_0000,
        0x4004_0000_0000_0000,
        0xc004_0000_0000_0000,
        0x41ef_ffff_ffdf_ffff,
        0x41ef_ffff_ffe0_0000,
        0x41ef_ffff_fff0_0000,
        0x41ef_ffff_ffff_ffff,
        0x41f0_0000_0000_0000,
        0x41f0_0000_0000_0001,
        0x43e0_0000_0000_0000,
        0x43ef_ffff_ffff_ffff,
        0x43f0_0000_0000_0000,
        0x43f0_0000_0000_0001,
        0x7fef_ffff_ffff_ffff,
        0xffef_ffff_ffff_ffff,
        0x7ff0_0000_0000_0000,
        0xfff0_0000_0000_0000,
        0x7ff0_0000_0000_0001,
        0x7ff8_0000_0000_0001,
        0xfff0_0000_0000_0001,
        0xfff8_0000_0000_0001,
    ];

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Direction {
        ToFloat,
        Rounded,
        Truncated,
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Encoding {
        Register,
        Memory,
        Embedded(EmbeddedRounding),
        Sae,
    }

    fn scalar_rounding(encoding: Encoding, direction: Direction, mxcsr: u16) -> EmbeddedRounding {
        use EmbeddedRounding::*;
        match (encoding, direction) {
            (Encoding::Embedded(rounding), _) => rounding,
            (_, Direction::Truncated) => TowardZero,
            _ => [NearestEven, Down, Up, TowardZero][usize::from((mxcsr >> 13) & 3)],
        }
    }

    fn reference(
        direction: Direction,
        precision: ScalarWidth,
        integer: Width,
        raw: u64,
        mode: EmbeddedRounding,
        mxcsr: u16,
    ) -> (u64, u16) {
        use EmbeddedRounding::*;
        if direction == Direction::ToFloat {
            // Use Rust's nearest-even integer cast, then select the adjacent
            // representation for directed rounding when its integer value differs.
            let value = u128::from(raw & integer.mask());
            let (bits, nearest) = match precision {
                ScalarWidth::W32 => {
                    let nearest = value as f32;
                    (u64::from(nearest.to_bits()), nearest as u128)
                }
                ScalarWidth::W64 => {
                    let nearest = value as f64;
                    (nearest.to_bits(), nearest as u128)
                }
            };
            if value == nearest {
                return (bits, 0);
            }
            let bits = match mode {
                Down | TowardZero if nearest > value => bits - 1,
                Up if nearest < value => bits + 1,
                _ => bits,
            };
            return (bits, PRECISION);
        }

        let (value, denormal) = match precision {
            ScalarWidth::W32 => {
                let value = f32::from_bits(raw as u32);
                (f64::from(value), value.is_subnormal())
            }
            ScalarWidth::W64 => {
                let value = f64::from_bits(raw);
                (value, value.is_subnormal())
            }
        };
        let value = if denormal && mxcsr & 0x40 != 0 {
            0.0f64.copysign(value)
        } else {
            value
        };
        let rounded = match mode {
            NearestEven => value.round_ties_even(),
            Down => value.floor(),
            Up => value.ceil(),
            TowardZero => value.trunc(),
        };
        let limit = (1u128 << integer.bits()) as f64;
        if !rounded.is_finite() || rounded < 0.0 || rounded >= limit {
            return (integer.mask(), INVALID);
        }
        (rounded as u64, if value == rounded { 0 } else { PRECISION })
    }

    fn machine(packet: &[u8; 116], source_bytes: usize) -> Machine {
        let mut model = Machine::default();
        model
            .map_memory(STACK, 0x30_0000u64.to_le_bytes().to_vec(), false)
            .unwrap();
        model
            .map_memory(INPUT, packet[..48].to_vec(), false)
            .unwrap();
        model
            .map_memory(INPUT + 65, packet[65..65 + source_bytes].to_vec(), false)
            .unwrap();
        model
            .map_memory(INPUT + 96, packet[96..104].to_vec(), false)
            .unwrap();
        model
            .map_memory(INPUT + 112, packet[112..].to_vec(), false)
            .unwrap();
        model.map_memory(OUTPUT, vec![0xa5; 56], true).unwrap();
        model.set_register(Gpr::Rsp, STACK);
        model.set_register(Gpr::Rdx, INPUT);
        model.set_register(Gpr::Rcx, OUTPUT);
        model.set_mxcsr(SAVED_MXCSR);
        model
    }

    let mut forms = Vec::new();
    for (mnemonic, precision, direction) in [
        ("vcvtusi2ss", ScalarWidth::W32, Direction::ToFloat),
        ("vcvtusi2sd", ScalarWidth::W64, Direction::ToFloat),
        ("vcvtss2usi", ScalarWidth::W32, Direction::Rounded),
        ("vcvtsd2usi", ScalarWidth::W64, Direction::Rounded),
        ("vcvttss2usi", ScalarWidth::W32, Direction::Truncated),
        ("vcvttsd2usi", ScalarWidth::W64, Direction::Truncated),
    ] {
        for (bits, integer, part) in [
            (32, Width::W32, RegisterPart::Low32),
            (64, Width::W64, RegisterPart::Full64),
        ] {
            let mut encodings = vec![("reg", Encoding::Register), ("mem", Encoding::Memory)];
            if direction == Direction::Truncated {
                encodings.push(("sae", Encoding::Sae));
            } else if !(direction == Direction::ToFloat
                && precision == ScalarWidth::W64
                && integer == Width::W32)
            {
                for (suffix, rounding) in [
                    ("rn", EmbeddedRounding::NearestEven),
                    ("rd", EmbeddedRounding::Down),
                    ("ru", EmbeddedRounding::Up),
                    ("rz", EmbeddedRounding::TowardZero),
                ] {
                    encodings.push((suffix, Encoding::Embedded(rounding)));
                }
            }
            for (suffix, encoding) in encodings {
                forms.push((
                    format!("{mnemonic}_u{bits}_{suffix}"),
                    precision,
                    direction,
                    integer,
                    part,
                    encoding,
                ));
            }
        }
    }
    assert_eq!(forms.len(), 56);
    let names: Vec<_> = forms.iter().map(|(name, ..)| name.as_str()).collect();
    let scratch = new_scratch();
    let fixture = build_masm_fixture("ir_unsigned_scalar", &names, &scratch);
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
    let exports = snapshot
        .pe_metadata(Cancellation::NEVER)
        .unwrap()
        .exports
        .unwrap();
    let native_available = std::is_x86_feature_detected!("avx512f");
    let mut manifest = Vec::new();
    let mut native_expected = Vec::new();
    let mut c_units = Vec::new();
    let mut comparisons = 0;
    let mut traps = 0;
    for (name, precision, direction, integer, part, encoding) in forms {
        let entry = exports
            .entries
            .iter()
            .find(|entry| entry.names.iter().any(|symbol| symbol.text == name))
            .expect(&name);
        let ir = snapshot.lift_ir(u64::from(entry.target_rva), 64).unwrap();
        let ast = leaf_ast(&snapshot, &ir);
        c_units.push(rendered_fixture_unit(
            &snapshot,
            u64::from(entry.target_rva),
            &name,
        ));
        assert!(ir.warnings.is_empty(), "{name}: {:?}", ir.warnings);
        let conversion: Vec<_> = ir
            .instructions
            .iter()
            .filter(|row| {
                matches!(
                    row.operation,
                    Operation::UnsignedToScalar { .. } | Operation::ScalarToUnsigned { .. }
                )
            })
            .collect();
        let [row] = conversion.as_slice() else {
            panic!("{name}: expected one conversion")
        };
        let register = Register {
            parent: Gpr::Rax,
            part,
        };
        let embedded = match encoding {
            Encoding::Embedded(rounding) => Some(rounding),
            _ => None,
        };
        let memory = encoding == Encoding::Memory;
        let check_address = |address: aletheia_core::ir::Address| {
            assert_eq!(
                (address.base, address.index, address.displacement),
                (Some(Gpr::Rdx), None, 65),
                "{name}"
            );
        };
        match (&row.operation, direction) {
            (
                Operation::UnsignedToScalar {
                    destination,
                    merge,
                    source,
                    width,
                    rounding,
                },
                Direction::ToFloat,
            ) => {
                assert_eq!(
                    (*destination, *merge, source.width(), *width, *rounding),
                    (Xmm::Xmm0, Xmm::Xmm1, integer, precision, embedded),
                    "{name}"
                );
                match (*source, memory) {
                    (Location::Register { register }, false) => assert_eq!(
                        register,
                        Register {
                            parent: Gpr::R8,
                            part
                        },
                        "{name}"
                    ),
                    (Location::Memory { address, .. }, true) => check_address(address),
                    _ => panic!("{name}: wrong source kind"),
                }
            }
            (
                Operation::ScalarToUnsigned {
                    destination,
                    source,
                    width,
                    rounding,
                },
                Direction::Rounded | Direction::Truncated,
            ) => {
                let expected_rounding = match (direction, embedded) {
                    (Direction::Truncated, _) => FloatToUnsignedRounding::Truncate {
                        suppress_exceptions: encoding == Encoding::Sae,
                    },
                    (_, Some(rounding)) => FloatToUnsignedRounding::Embedded { rounding },
                    _ => FloatToUnsignedRounding::Mxcsr,
                };
                assert_eq!(
                    (*destination, *width, *rounding),
                    (register, precision, expected_rounding),
                    "{name}"
                );
                match (*source, memory) {
                    (
                        ScalarLocation::Xmm {
                            register: Xmm::Xmm2,
                        },
                        false,
                    ) => {}
                    (ScalarLocation::Memory { address }, true) => check_address(address),
                    _ => panic!("{name}: wrong source kind"),
                }
            }
            _ => panic!("{name}: wrong conversion direction"),
        }

        let mut native_inputs = Vec::new();
        let curated = match (direction, precision) {
            (Direction::ToFloat, _) => UINTS,
            (_, ScalarWidth::W32) => SINGLES,
            (_, ScalarWidth::W64) => DOUBLES,
        };
        let mut seed = 0xbde7_e29b_cafe_4055u64;
        let random = std::iter::repeat_with(|| {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            seed
        })
        .take(16);
        for raw in curated.iter().copied().chain(random) {
            for control in CONTROLS {
                let mut packet: [u8; 116] = std::array::from_fn(|i| 0x41 + i as u8);
                packet[65..73].copy_from_slice(&raw.to_le_bytes());
                packet[112..116].copy_from_slice(&u32::from(control).to_le_bytes());
                let source_bytes = if direction == Direction::ToFloat {
                    (integer.bits() / 8) as usize
                } else if memory {
                    (precision.width().bits() / 8) as usize
                } else {
                    16
                };
                let (value, raised) = reference(
                    direction,
                    precision,
                    integer,
                    raw,
                    scalar_rounding(encoding, direction, control),
                    control,
                );
                let raised = if embedded.is_some() || encoding == Encoding::Sae {
                    0
                } else {
                    raised
                };
                let execution = compare_leaf(&ast, &ir, 64, || machine(&packet, source_bytes));
                let unmasked = raised & !(control >> 7);
                comparisons += 1;
                if unmasked != 0 {
                    traps += 1;
                    assert!(
                        matches!(execution, Err(EvalError::SimdFloatingPoint { va, exceptions }) if va == row.source.va && exceptions == unmasked),
                        "{name}({raw:#x}, {control:#x}): {:?}",
                        execution.as_ref().err()
                    );
                    continue;
                }
                let result = execution
                    .unwrap_or_else(|error| panic!("{name}({raw:#x}, {control:#x}): {error:?}"));
                let mut expected = [0xa5u8; 56];
                if direction == Direction::ToFloat {
                    let bytes = (precision.width().bits() / 8) as usize;
                    expected[..bytes].copy_from_slice(&value.to_le_bytes()[..bytes]);
                    expected[bytes..16].copy_from_slice(&packet[32 + bytes..48]);
                    expected[16..32].fill(0);
                    expected[32..40].copy_from_slice(&packet[96..104]);
                } else {
                    expected[..32].copy_from_slice(&packet[..32]);
                    expected[32..40].copy_from_slice(&value.to_le_bytes());
                }
                expected[40..44].copy_from_slice(&u32::from(control | raised).to_le_bytes());
                expected[44..47].copy_from_slice(&[1, 0, 1]);
                expected[48..52].copy_from_slice(&u32::from(SAVED_MXCSR).to_le_bytes());
                expected[52..56].copy_from_slice(&u32::from(SAVED_MXCSR).to_le_bytes());
                let actual: [u8; 56] = std::array::from_fn(|i| {
                    result
                        .machine
                        .read_memory(OUTPUT + i as u64, Width::W8)
                        .unwrap() as u8
                });
                assert_eq!(actual, expected, "{name}({raw:#x}, {control:#x})");
                assert_eq!(result.machine.mxcsr(), SAVED_MXCSR, "{name}");
                if native_available && control & 0x1f80 == 0x1f80 {
                    native_inputs.extend(packet);
                    native_expected.push(expected);
                }
            }
        }
        if native_available {
            fs::write(
                scratch.join(format!("native-{}.bin", manifest.len())),
                native_inputs,
            )
            .unwrap();
            manifest.push(name);
        }
    }

    println!(
        "56 unsigned scalar forms matched {comparisons} independent reference cases, including {traps} modeled traps"
    );
    let rebuilt = build_vector_float_replays(&scratch, &c_units);
    println!("All 56 unsigned scalar exports compiled and linked at /Od and /O2");
    if !native_available {
        println!("NOT RUN: native unsigned scalar conversions (AVX-512F is unavailable)");
        return;
    }
    let manifest_path = scratch.join("native-forms.json");
    fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();
    let python = env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into());
    let observe = |image: &Path| {
        checked_output(
            Command::new(&python)
                .args([
                    "-I",
                    "-c",
                    r#"
import ctypes, json, pathlib, sys

dll = ctypes.WinDLL(sys.argv[1])
manifest = pathlib.Path(sys.argv[2])
source = ctypes.create_string_buffer(116)
output = ctypes.create_string_buffer(56)
results = bytearray()
for index, name in enumerate(json.loads(manifest.read_text(encoding='utf-8'))):
    call = getattr(dll, name)
    call.argtypes = (ctypes.c_void_p, ctypes.c_void_p)
    call.restype = None
    data = (manifest.parent / f'native-{index}.bin').read_bytes()
    for start in range(0, len(data), 116):
        ctypes.memmove(source, data[start:start+116], 116)
        ctypes.memset(output, 0xa5, 56)
        call(output, source)
        results.extend(output.raw)
sys.stdout.buffer.write(results)
"#,
                ])
                .arg(image)
                .arg(&manifest_path),
        )
        .stdout
    };
    let actual = observe(&fixture);
    assert_eq!(actual.len(), 56 * native_expected.len());
    for (index, (actual, expected)) in actual
        .as_chunks::<56>()
        .0
        .iter()
        .zip(&native_expected)
        .enumerate()
    {
        assert_eq!(&actual[..48], &expected[..48], "native case {index}");
        assert_eq!(
            &actual[48..52],
            &actual[52..56],
            "native case {index}: MXCSR restore"
        );
    }
    println!(
        "Matched {} AVX-512F native scalar records",
        native_expected.len()
    );
    for (level, image) in rebuilt {
        let replay = observe(&image);
        assert_eq!(replay.len(), actual.len());
        for (index, (found, expected)) in replay
            .as_chunks::<56>()
            .0
            .iter()
            .zip(actual.as_chunks::<56>().0)
            .enumerate()
        {
            assert_eq!(&found[..48], &expected[..48], "{level} case {index}");
            assert_eq!(
                &found[48..52],
                &found[52..56],
                "{level} case {index}: MXCSR restore"
            );
        }
        println!(
            "56 unsigned scalar exports at {level}: {} recompiled C comparisons",
            native_expected.len()
        );
    }
}

#[test]
#[ignore = "requires the MSVC x64 assembler and Windows Python"]
fn win64_c_opaque_pointer_reads_match_native() {
    use aletheia_core::cancellation::Cancellation;

    // Shapes the typed pointee proofs refuse, rendered through exact
    // load and store accessors instead. Each runs natively and as
    // recompiled C on memory below 4 GiB, laid out so that a write before a
    // pointee read aliases it on half of the cases.
    const OBSERVE: &str = r#"
import ctypes as ct, hashlib, json, struct, sys
kernel = ct.WinDLL("kernel32", use_last_error=True)
kernel.VirtualAlloc.restype = ct.c_void_p
kernel.VirtualAlloc.argtypes = (ct.c_void_p, ct.c_size_t, ct.c_uint32, ct.c_uint32)
# The second 64 KiB of the arena stays reserved and uncommitted, so any
# access to it faults.
arena = None
for hint in range(0x10000000, 0x7f000000, 0x01000000):
    arena = kernel.VirtualAlloc(hint, 0x20000, 0x2000, 0x01)
    if arena:
        break
assert arena and arena + 0x20000 <= 1 << 32
assert kernel.VirtualAlloc(arena, 0x10000, 0x1000, 0x04) == arena
def put64(address, value): ct.c_uint64.from_address(address).value = value
def put32(address, value): ct.c_uint32.from_address(address).value = value
def get64(address): return ct.c_uint64.from_address(address).value
def clear():
    ct.memset(arena, 0, 0x10000)
    for index in range(0x80):
        ct.c_uint8.from_address(arena + 0x200 + index).value = (index * 37 + 11) & 255
        ct.c_uint8.from_address(arena + 0x600 + index).value = (index * 91 + 5) & 255
def digest(): return hashlib.sha256(ct.string_at(arena, 0x10000)).hexdigest()
dll = ct.WinDLL(sys.argv[1])
name = sys.argv[2]
function = getattr(dll, name)
function.restype = ct.c_uint64
values = (0, 1, 0x7fffffff, 0x80000000, 0xffffffff, 0x12345678)
out = []
if name in ("read_after_writer", "read_home_after_writer", "read_with_rbx_after_writer",
            "pointee_read_after_write"):
    # The callee or the function writes the value at p+16 or p+8 and then
    # reads [[p] + 0x24] or [[p] + 0x20].
    written, read = (8, 0x20) if name == "pointee_read_after_write" else (0x10, 0x24)
    function.argtypes = (ct.c_uint64, ct.c_uint32)
    for alias in (False, True):
        for value in values:
            clear()
            pointer = arena + 0x100
            if alias:
                root = pointer + written - read
            else:
                root = arena + 0x400
                put32(root + read, value ^ 0xa5a5a5a5)
            put64(pointer, root)
            result = function(pointer, value) & 0xffffffff
            out.append([result, digest()])
elif name in ("read_negative_disp32", "read_min_disp32"):
    displacement = 8 if name == "read_negative_disp32" else 0x80000000
    function.argtypes = (ct.c_uint64,)
    for value in values:
        clear()
        pointer = arena + 0x100
        put32(arena + 0x400, value ^ 0x5a5a5a5a)
        put64(pointer, arena + 0x400 + displacement)
        out.append([function(pointer) & 0xffffffff, digest()])
else:
    # Cursor {data, size, position} at arena+0x100; data at arena+0x200;
    # captured_wrong_root reads its bound from the first argument's +8;
    # captured_late stores the first argument as the data pointer first;
    # captured_unchecked_path skips the bound check when the first argument
    # is nonzero.
    function.argtypes = (ct.c_uint64, ct.c_uint64)
    sizes = (0, 1, 7, 32, 63, 0x100000000, 0x100000003, 0xffffffff00000005)
    # With size 0 every bound check fails, so this start, which would read
    # from the uncommitted pages, crashes any read hoisted above the guard.
    fault = 0x18000 - 0x200
    firsts = (0, 0x1234) if name == "captured_unchecked_path" else (None,)
    for first_choice in firsts:
        for size in sizes:
            # The unchecked path reads at any start, so it gets no fault start.
            faults = (fault,) if size == 0 and not first_choice else ()
            for start in (0, 1, 6, 31, 62, 63, 64) + faults:
                clear()
                cursor = arena + 0x100
                put64(cursor, arena + 0x200)
                put64(cursor + 8, size)
                put64(cursor + 16, start)
                other = arena + 0x300
                put64(other + 8, size)
                first = {"captured_wrong_root": other, "captured_late": arena + 0x600}.get(name, 0x1234)
                if first_choice is not None:
                    first = first_choice
                result = function(first, cursor) & 0xffffffff
                out.append([result, get64(cursor + 16), digest()])
print(json.dumps(out))
"#;
    let python = env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into());
    let observe = |dll: &Path, name: &str| -> Vec<serde_json::Value> {
        let output = checked_output(
            Command::new(&python)
                .args(["-I", "-c", OBSERVE])
                .arg(dll)
                .arg(name),
        );
        serde_json::from_slice(&output.stdout).unwrap()
    };
    let groups: [(&str, &[&str]); 4] = [
        (
            "ir_spill_calls",
            &[
                "read_after_writer",
                "read_home_after_writer",
                "read_with_rbx_after_writer",
            ],
        ),
        ("ir_strings", &["pointee_read_after_write"]),
        (
            "ir_wide_pointee",
            &["read_negative_disp32", "read_min_disp32"],
        ),
        (
            "ir_captured_reads",
            &[
                "captured_narrow",
                "captured_wrong_root",
                "captured_changed_index",
                "captured_late",
                "captured_partial_pointer",
                "captured_unchecked_path",
            ],
        ),
    ];
    for (fixture_name, exports) in groups {
        let fixture = build_masm_fixture(fixture_name, exports, &new_scratch());
        let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
        let table = snapshot
            .pe_metadata(Cancellation::NEVER)
            .unwrap()
            .exports
            .unwrap();
        let entry = |name: &str| {
            u64::from(
                table
                    .entries
                    .iter()
                    .find(|entry| entry.names.iter().any(|export| export.text == name))
                    .unwrap()
                    .target_rva,
            )
        };
        for &name in exports {
            let mut unit = rendered_fixture_unit(&snapshot, entry(name), name);
            let analysis = snapshot.analyze_ir(entry(name), 128).unwrap();
            // The writer callers link the callee's own C.
            if let [site] = analysis.frame.call_sites.as_slice() {
                assert!(site.closed_integer_leaf, "{name}");
                assert!(site.pointer_memory.unwrap().writes, "{name}");
                let rva = site.target_rva;
                let callee = render_native(&snapshot, u64::from(rva), 128, Renderer::C);
                assert_eq!(callee.dialect, Some(Dialect::C), "{}", callee.source);
                let symbol = &callee.ast.as_ref().unwrap().signature.name;
                let definition = callee
                    .source
                    .lines()
                    .find(|line| line.contains(&format!("{symbol}(")))
                    .unwrap();
                let pointer = if definition.contains("(void *") {
                    "pointer"
                } else {
                    "(uint64_t)pointer"
                };
                unit.push_str(&format!(
                    "\n{}\nuint32_t aletheia_call_{rva:x}(void *pointer, uint32_t value) {{\n    return {symbol}({pointer}, value);\n}}\n",
                    callee.source
                ));
            } else {
                assert!(analysis.frame.call_sites.is_empty(), "{name}");
            }
            let native = observe(&fixture, name);
            assert!(native.len() >= 6, "{name}");
            check_c_fixture_unit(name, &unit, &native, |dll| observe(dll, name));
        }
    }
}

#[test]
#[ignore = "requires the MSVC x64 assembler and Windows Python"]
fn win64_c_pointer_provenance_through_phis_and_reloads_matches_native() {
    use aletheia_core::cancellation::Cancellation;

    // Pointer accesses the C renderer admits on pointer provenance through
    // frame-slot reloads and loop phis (decompiler completion map P1.1): a
    // debug-build pointer advanced in its home slot and read through each
    // reload, and a loop-carried cursor indexed by the distance between two
    // inputs. Each runs natively and as recompiled C at /Od and /O2.
    const OBSERVE: &str = r#"
import ctypes as ct, hashlib, json, sys
dll = ct.WinDLL(sys.argv[1])
name = sys.argv[2]
function = getattr(dll, name)
function.restype = ct.c_uint32
out = []
for n in (1, 2, 3, 7, 16):
    for seed in range(3):
        buffer = (ct.c_uint8 * 128)(*[(index * 29 + seed * 7 + 3) & 255 for index in range(128)])
        base = ct.addressof(buffer)
        if name == "carried_sum":
            function.argtypes = (ct.c_void_p, ct.c_void_p, ct.c_uint32)
            result = function(base, base + 64, n)
        else:
            function.argtypes = (ct.c_void_p, ct.c_uint32)
            result = function(base, n)
        out.append([result, hashlib.sha256(bytes(buffer)).hexdigest()])
print(json.dumps(out))
"#;
    let python = env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into());
    let observe = |dll: &Path, name: &str| -> Vec<serde_json::Value> {
        let output = checked_output(
            Command::new(&python)
                .args(["-I", "-c", OBSERVE])
                .arg(dll)
                .arg(name),
        );
        serde_json::from_slice(&output.stdout).unwrap()
    };
    let exports = ["spilled_sum", "carried_sum", "offset_read"];
    const IMAGE_OFFSET: &str = "image_offset_read";
    let fixture = build_masm_fixture(
        "c_pointer_provenance",
        &[&exports[..], &[IMAGE_OFFSET][..]].concat(),
        &new_scratch(),
    );
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
    let table = snapshot
        .pe_metadata(Cancellation::NEVER)
        .unwrap()
        .exports
        .unwrap();
    for name in exports {
        let rva = table
            .entries
            .iter()
            .find(|entry| entry.names.iter().any(|export| export.text == name))
            .unwrap()
            .target_rva;
        let unit = rendered_fixture_unit(&snapshot, u64::from(rva), name);
        let native = observe(&fixture, name);
        assert_eq!(native.len(), 15, "{name}");
        check_c_fixture_unit(name, &unit, &native, |dll| observe(dll, name));
    }
    // An image address plus the pointer: only the immediate's value differs
    // from offset_read, so the image range alone keeps the read out of C.
    let rva = table
        .entries
        .iter()
        .find(|entry| entry.names.iter().any(|export| export.text == IMAGE_OFFSET))
        .unwrap()
        .target_rva;
    let view = render_native(&snapshot, u64::from(rva), 64, Renderer::C);
    assert_eq!(view.dialect, Some(Dialect::Evidence), "{}", view.source);
}
