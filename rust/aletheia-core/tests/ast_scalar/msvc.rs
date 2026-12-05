//! Compiler-backed checks for scalar XMM moves in the C preview. `ir_msvc.rs`
//! includes this module so it reuses that file's C recompilation harness
//! (`assert_win64_c_export_returns`, `/Od` and `/O2`) and the MSVC fixture
//! support. Native results come from the fixture DLLs: `ast_scalar.c` built by
//! MSVC with and without `/arch:AVX2`, and a MASM fixture assembled from the
//! shared byte fixtures for the register forms MSVC does not emit.
//!
//! Each case places bit patterns (signalling and quiet NaN payloads,
//! denormals, `-0.0`, infinities) in a 64-byte buffer at aligned, unaligned,
//! overlapping and identical offsets, then calls the function with pointers
//! into it. The native call yields the return value and the final bytes. The
//! straight-line leaf runs each instruction once, in order, so its memory
//! events are the instruction stream's memory operands at those offsets. The
//! IR evaluator replays every case and must match the native bytes, the
//! return value and those store events. The recompiled C records every hook
//! call (kind, offset, width) and must match the events in order, the native
//! final bytes, and the native return value, at `/Od` and `/O2`.

use super::*;
use aletheia_core::cancellation::Cancellation;
use aletheia_core::decompile::render::TokenKind;
use aletheia_core::ir::{Location, ScalarLocation, ScalarWidth, Value};

#[path = "bytes.rs"]
mod bytes;

const BUFFER: usize = 64;

/// Destination, source and second-source offsets into the buffer: aligned,
/// unaligned, identical, overlapping, all three identical, and reversed.
const SCENARIOS: [[u8; 3]; 6] = [
    [0, 24, 48],
    [1, 27, 45],
    [8, 8, 40],
    [10, 12, 44],
    [3, 3, 3],
    [17, 13, 33],
];

const F32_VALUES: [u64; 13] = [
    0x7fa0_0001, // signalling NaN
    0xff80_0001, // negative signalling NaN
    0x7fc0_0000, // quiet NaN
    0xffc1_2345, // negative quiet NaN with a payload
    0x0000_0001, // smallest denormal
    0x807f_ffff, // largest negative denormal
    0x8000_0000, // -0.0
    0x0000_0000,
    0x7f80_0000, // +inf
    0xff80_0000, // -inf
    0x3f80_0000, // 1.0
    0x1234_5678,
    0xdead_beef,
];

const F64_VALUES: [u64; 12] = [
    0x7ff0_0000_0000_0001, // signalling NaN
    0xfff4_0000_0000_0000, // negative signalling NaN
    0x7ff8_0000_0000_0000, // quiet NaN
    0xfff8_0000_dead_0001, // negative quiet NaN with a payload
    0x0000_0000_0000_0001, // smallest denormal
    0x800f_ffff_ffff_ffff, // largest negative denormal
    0x8000_0000_0000_0000, // -0.0
    0x7ff0_0000_0000_0000, // +inf
    0xfff0_0000_0000_0000, // -inf
    0x3ff0_0000_0000_0000, // 1.0
    0x0123_4567_89ab_cdef,
    0xfedc_ba98_7654_3210,
];

/// Exports of `ast_scalar.c`.
const C_EXPORTS: [&str; 9] = [
    "copy_f32",
    "copy_f64",
    "copy_offset_f32",
    "copy_offset_f64",
    "swap_f32",
    "swap_f64",
    "rotate_f32",
    "fan_f32",
    "move_f32",
];

/// MASM exports from the shared byte fixtures that must render in C.
const MASM_ADMITTED: [(&str, &[u8]); 10] = [
    ("legacy_copy_32", bytes::LEGACY_COPY_32),
    ("legacy_copy_64", bytes::LEGACY_COPY_64),
    ("legacy_register_32", bytes::LEGACY_REGISTER_32),
    ("legacy_register_64", bytes::LEGACY_REGISTER_64),
    ("legacy_swap_32", bytes::LEGACY_SWAP_32),
    ("vex_copy_32", bytes::VEX_COPY_32),
    ("vex_copy_64", bytes::VEX_COPY_64),
    ("vex_merge_32", bytes::VEX_MERGE_32),
    ("vex_merge_64", bytes::VEX_MERGE_64),
    ("mixed_forms_32", bytes::MIXED_FORMS_32),
];

/// MASM exports that must fall back, with the refusing instruction's offset
/// in the function and the CLI's typed refusal (`reason` for this slice).
const MASM_REFUSED: [(&str, &[u8], u64, &str); 9] = [
    (
        "upper_after_load",
        bytes::UPPER_AFTER_LOAD,
        4,
        "upper_lane_observed",
    ),
    (
        "unknown_ymm_by_vector_store",
        bytes::UNKNOWN_YMM_BY_VECTOR_STORE,
        4,
        "upper_lane_observed",
    ),
    (
        "mixed_width_narrow",
        bytes::MIXED_WIDTH_NARROW,
        4,
        "mixed_width",
    ),
    (
        "mixed_width_kept_upper",
        bytes::MIXED_WIDTH_KEPT_UPPER,
        13,
        "mixed_width",
    ),
    (
        "undefined_source",
        bytes::UNBOUND_LANE,
        0,
        "undefined_source",
    ),
    (
        "nonvolatile_write",
        bytes::NONVOLATILE_WRITE,
        0,
        "nonvolatile_write",
    ),
    // The store goes through rcx after the call: an unproved call's volatile
    // result may address the frame, so the frame is partial first.
    ("call_between", bytes::CALL_BETWEEN, 7, "partial_frame"),
    ("branch_around", bytes::BRANCH_AROUND, 7, "control_flow"),
    ("stack_spill", bytes::STACK_SPILL, 4, "stack_escape"),
];

// These signatures use different ABI carriers than compare_exports.
const MASM_SCALAR_ABI: [(&str, &[u8], &str); 2] = [
    (
        "scalar_parameter",
        bytes::UNDEFINED_SOURCE,
        "aletheia_f32_to_bits",
    ),
    (
        "scalar_return",
        bytes::SCALAR_RETURN,
        "aletheia_f32_from_bits",
    ),
];

fn machine_identifier(name: &str) -> bool {
    const NAMES: [&str; 44] = [
        "flags", "eflags", "rflags", "rip", "eip", "mxcsr", "rax", "eax", "ax", "al", "ah", "rcx",
        "ecx", "cx", "cl", "ch", "rdx", "edx", "dx", "dl", "dh", "rbx", "ebx", "bx", "bl", "bh",
        "rsp", "esp", "sp", "spl", "rbp", "ebp", "bp", "bpl", "rsi", "esi", "si", "sil", "rdi",
        "edi", "di", "dil", "st0", "k1",
    ];
    if NAMES.contains(&name) {
        return true;
    }
    if ["xmm", "ymm", "zmm"].iter().any(|prefix| {
        name.strip_prefix(prefix)
            .is_some_and(|n| n.parse::<u8>().is_ok())
    }) {
        return true;
    }
    name.strip_prefix('r').is_some_and(|number| {
        number
            .trim_end_matches(['b', 'w', 'd'])
            .parse::<u8>()
            .is_ok_and(|number| (8..=15).contains(&number))
    })
}

fn export_rva(snapshot: &AnalysisSnapshot, name: &str) -> u64 {
    let exports = snapshot
        .pe_metadata(Cancellation::NEVER)
        .unwrap()
        .exports
        .unwrap();
    u64::from(
        exports
            .entries
            .iter()
            .find(|entry| entry.names.iter().any(|export| export.text == name))
            .unwrap_or_else(|| panic!("export {name}"))
            .target_rva,
    )
}

fn target_ops(ir: &Function) -> usize {
    ir.instructions
        .iter()
        .filter(|instruction| {
            matches!(
                instruction.operation,
                Operation::ScalarMove { .. }
                    | Operation::MergeAvxScalar { .. }
                    | Operation::LoadAvxScalar { .. }
            )
        })
        .count()
}

/// One memory event: store or load, buffer offset, byte count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Event {
    store: bool,
    offset: u8,
    bytes: u8,
}

/// Memory operations specified by the authored MASM fixture, independent of
/// the decoder and IR. Compiler-generated wrappers use their lifted schedule.
fn masm_schedule(name: &str, offsets: [u8; 3]) -> Option<Vec<Event>> {
    let [destination, source, _] = offsets;
    let load = |offset, bytes| Event {
        store: false,
        offset,
        bytes,
    };
    let store = |offset, bytes| Event {
        store: true,
        offset,
        bytes,
    };
    Some(match name {
        "legacy_copy_32" | "vex_copy_32" | "vex_merge_32" => {
            vec![load(source, 4), store(destination, 4)]
        }
        "legacy_copy_64" => vec![load(source, 8), store(destination, 8)],
        "legacy_register_32" => vec![load(source + 1, 4), store(destination + 3, 4)],
        "legacy_register_64" => vec![load(source + 5, 8), store(destination + 1, 8)],
        "legacy_swap_32" => vec![
            load(source, 4),
            load(destination, 4),
            store(destination, 4),
            store(source, 4),
        ],
        "vex_copy_64" => vec![load(source + 3, 8), store(destination + 7, 8)],
        "vex_merge_64" => vec![load(source + 2, 8), store(destination + 6, 8)],
        "mixed_forms_32" => vec![
            load(source, 4),
            store(destination + 2, 4),
            store(destination + 9, 4),
        ],
        _ => return None,
    })
}

/// The memory events of a straight-line leaf for argument offsets, from its
/// instruction stream. Panics on a form the fixtures do not use.
fn schedule(ir: &Function, offsets: [u8; 3]) -> Vec<Event> {
    let mut events = Vec::new();
    for instruction in &ir.instructions {
        let (store, address, width) = match instruction.operation {
            Operation::ScalarMove {
                destination: ScalarLocation::Memory { address },
                width,
                ..
            } => (true, address, width.width()),
            Operation::ScalarMove {
                source: ScalarLocation::Memory { address },
                width,
                ..
            }
            | Operation::LoadAvxScalar { address, width, .. } => (false, address, width.width()),
            Operation::ScalarMove { .. }
            | Operation::MergeAvxScalar { .. }
            | Operation::ZeroVectorUpper
            | Operation::Return { stack_adjust: 0 }
            | Operation::Nop => continue,
            Operation::Move {
                destination:
                    Location::Register {
                        register:
                            aletheia_core::ir::Register {
                                parent: Gpr::Rax, ..
                            },
                    },
                source: Value::Immediate { .. },
                ..
            }
            | Operation::Update {
                destination:
                    Location::Register {
                        register:
                            aletheia_core::ir::Register {
                                parent: Gpr::Rax, ..
                            },
                    },
                source:
                    Value::Read {
                        location: Location::Register { .. },
                    },
                ..
            } => continue,
            ref other => panic!("unexpected fixture operation {other:?}"),
        };
        let base = match address.base {
            Some(Gpr::Rcx) => offsets[0],
            Some(Gpr::Rdx) => offsets[1],
            Some(Gpr::R8) => offsets[2],
            other => panic!("unexpected base {other:?}"),
        };
        assert!(address.index.is_none());
        let offset = u64::from(base) + address.displacement;
        let bytes = (width.bits() / 8) as u8;
        assert!(offset + u64::from(bytes) <= BUFFER as u64);
        events.push(Event {
            store,
            offset: offset as u8,
            bytes,
        });
    }
    events
}

fn value_width(ir: &Function) -> Option<ScalarWidth> {
    ir.instructions
        .iter()
        .find_map(|instruction| match instruction.operation {
            Operation::ScalarMove { width, .. }
            | Operation::LoadAvxScalar { width, .. }
            | Operation::MergeAvxScalar { width, .. } => Some(width),
            _ => None,
        })
}

/// One native call: the initial buffer and the argument offsets.
#[derive(Clone)]
struct Case {
    initial: Vec<u8>,
    offsets: [u8; 3],
}

fn cases(width: ScalarWidth) -> Vec<Case> {
    let values: &[u64] = match width {
        ScalarWidth::W32 => &F32_VALUES,
        ScalarWidth::W64 => &F64_VALUES,
    };
    let bytes = (width.width().bits() / 8) as usize;
    let mut cases = Vec::new();
    for (index, &value) in values.iter().enumerate() {
        for offsets in SCENARIOS {
            let mut initial: Vec<u8> = (0..BUFFER)
                .map(|at| (at as u8).wrapping_mul(37).wrapping_add(11 + index as u8))
                .collect();
            // The destination and second source first, so an alias keeps the
            // first source's bits.
            let others = [
                (offsets[0], values[(index + 3) % values.len()]),
                (offsets[2], values[(index + 5) % values.len()]),
                (offsets[1], value),
            ];
            for (offset, bits) in others {
                let at = usize::from(offset);
                initial[at..at + bytes].copy_from_slice(&bits.to_le_bytes()[..bytes]);
            }
            cases.push(Case { initial, offsets });
        }
    }
    cases
}

/// Calls each export natively on its cases with three pointer arguments.
const NATIVE_SCALAR: &str = r#"
import ctypes, json, sys
fixture = ctypes.WinDLL(sys.argv[1])
with open(sys.argv[2]) as plan_file:
    plan = json.load(plan_file)
results = []
for name, cases in plan:
    function = getattr(fixture, name)
    function.argtypes = (ctypes.c_void_p,) * 3
    function.restype = ctypes.c_uint32
    outcomes = []
    for initial, offsets in cases:
        buffer = (ctypes.c_ubyte * len(initial)).from_buffer_copy(bytes(initial))
        base = ctypes.addressof(buffer)
        result = function(*(base + offset for offset in offsets))
        outcomes.append([result, list(bytes(buffer))])
    results.append(outcomes)
print(json.dumps(results))
"#;

/// A function rendered in C, with its cases and native outcomes.
struct Rendered {
    name: String,
    source: String,
    /// `void *` or `uint64_t` for each parameter, in order.
    pointers: Vec<bool>,
    cases: Vec<Case>,
    events: Vec<Vec<Event>>,
    native: Vec<(u32, Vec<u8>)>,
}

/// Checks a C rendering the way the corpus preview audit does, plus this
/// slice's rules: a valid AST, no register names (XMM included), a source
/// line for every scalar move, and one width-matched hook per memory access.
fn assert_clean_c(snapshot: &AnalysisSnapshot, rva: u64, report: &DecompiledFunction, name: &str) {
    let ir = snapshot.lift_ir(rva, 1000).unwrap();
    let tree = report.ast.as_ref().unwrap();
    assert!(
        ast::check::validate(tree, Some(&ir)).is_empty(),
        "{name}\n{}",
        report.source
    );
    assert!(!report.tokens.is_empty(), "{name}");
    for token in &report.tokens {
        let text = &report.source[token.start..token.start + token.len];
        assert!(
            token.kind != TokenKind::Identifier || !machine_identifier(text),
            "{name}: machine identifier {text}\n{}",
            report.source
        );
    }
    let lines: Vec<_> = report.source.lines().collect();
    for instruction in &ir.instructions {
        let va = instruction.source.va;
        let hook = match instruction.operation {
            Operation::ScalarMove {
                destination: ScalarLocation::Memory { .. },
                width,
                ..
            } => Some(format!("store_u{}(", width.width().bits())),
            Operation::ScalarMove {
                source: ScalarLocation::Memory { .. },
                width,
                ..
            }
            | Operation::LoadAvxScalar { width, .. } => {
                Some(format!("= load_u{}(", width.width().bits()))
            }
            Operation::ScalarMove { .. } | Operation::MergeAvxScalar { .. } => None,
            _ => continue,
        };
        let line = report
            .source_locations
            .iter()
            .find(|location| location.address == va)
            .map(|location| lines[location.line - 1])
            .unwrap_or_else(|| panic!("{name}: no line for {va:#x}\n{}", report.source));
        if let Some(hook) = hook {
            assert!(line.contains(&hook), "{name}: {line}");
        }
    }
}

/// The IR evaluator matches the native bytes, return value and stores.
fn assert_ir_replay(ir: &Function, rendered: &Rendered) {
    const STACK: u64 = 0x30_0000;
    const BASE: u64 = 0x10_0000;
    for ((case, events), (result, native)) in rendered
        .cases
        .iter()
        .zip(&rendered.events)
        .zip(&rendered.native)
    {
        let mut machine = Machine::default().with_memory_write_trace();
        machine
            .map_memory(STACK, 0x30_0000u64.to_le_bytes().to_vec(), false)
            .unwrap();
        machine
            .map_memory(BASE, case.initial.clone(), true)
            .unwrap();
        machine.set_register(Gpr::Rsp, STACK);
        for (register, offset) in [Gpr::Rcx, Gpr::Rdx, Gpr::R8].into_iter().zip(case.offsets) {
            machine.set_register(register, BASE + u64::from(offset));
        }
        let execution = machine.run(ir, 1000).unwrap();
        assert_eq!(
            execution.machine.register(Gpr::Rax) as u32,
            *result,
            "{}",
            rendered.name
        );
        let bytes: Vec<u8> = (0..BUFFER as u64)
            .map(|at| execution.machine.read_memory(BASE + at, Width::W8).unwrap() as u8)
            .collect();
        assert_eq!(&bytes, native, "{} {:?}", rendered.name, case.offsets);
        let stores: Vec<_> = execution
            .machine
            .memory_writes()
            .unwrap()
            .iter()
            .map(|write| Event {
                store: true,
                offset: (write.address - BASE) as u8,
                bytes: write.bytes.len() as u8,
            })
            .collect();
        let expected: Vec<_> = events.iter().copied().filter(|event| event.store).collect();
        assert_eq!(stores, expected, "{}", rendered.name);
    }
}

const HOOKS: &str = r#"
static uint8_t memory_bytes[64];
static const uint8_t *expected;
static uint32_t expected_count, event_count, event_bad;
static uint64_t offset_of(uint64_t address) { return address - (uint64_t)memory_bytes; }
static void record(uint32_t kind, uint64_t address, uint32_t bytes) {
    uint64_t offset = offset_of(address);
    const uint8_t *event = expected + 3 * event_count;
    if (event_count >= expected_count || offset > 64 - bytes || event[0] != kind
        || event[1] != offset || event[2] != bytes) {
        event_bad = 1;
    }
    ++event_count;
}
static uint64_t get(uint64_t address, uint32_t bytes) {
    uint64_t offset = offset_of(address), value = 0;
    uint32_t i;
    if (offset > 64 - bytes) { return 0; }
    for (i = 0; i < bytes; ++i) { value |= (uint64_t)memory_bytes[offset + i] << (8 * i); }
    return value;
}
static void put(uint64_t address, uint32_t bytes, uint64_t value) {
    uint64_t offset = offset_of(address);
    uint32_t i;
    if (offset > 64 - bytes) { return; }
    for (i = 0; i < bytes; ++i) { memory_bytes[offset + i] = (uint8_t)(value >> (8 * i)); }
}
uint8_t load_u8(uint64_t address) { record(0, address, 1); return (uint8_t)get(address, 1); }
uint16_t load_u16(uint64_t address) { record(0, address, 2); return (uint16_t)get(address, 2); }
uint32_t load_u32(uint64_t address) { record(0, address, 4); return (uint32_t)get(address, 4); }
uint64_t load_u64(uint64_t address) { record(0, address, 8); return get(address, 8); }
void store_u8(uint64_t address, uint8_t value) { record(1, address, 1); put(address, 1, value); }
void store_u16(uint64_t address, uint16_t value) { record(1, address, 2); put(address, 2, value); }
void store_u32(uint64_t address, uint32_t value) { record(1, address, 4); put(address, 4, value); }
void store_u64(uint64_t address, uint64_t value) { record(1, address, 8); put(address, 8, value); }
"#;

fn bytes_table(rows: impl Iterator<Item = Vec<u8>>) -> String {
    rows.map(|row| {
        let row: Vec<_> = row.iter().map(|byte| format!("{byte:#x}")).collect();
        format!("{{{}}}", row.join(","))
    })
    .collect::<Vec<_>>()
    .join(",\n")
}

/// Recompiles rendered functions with the shared harness (`/Od` and `/O2`).
/// Returns the comparisons made at each optimization level.
fn assert_rendered(functions: &[Rendered]) -> usize {
    let mut comparisons = 0;
    for chunk in functions.chunks(4) {
        let mut source = String::from(HOOKS);
        let mut setup = String::new();
        let mut calls = String::new();
        let mut cases = Vec::new();
        for (index, function) in chunk.iter().enumerate() {
            let alias = format!("rendered_{index}");
            source.push_str(&format!(
                "#define {name} {alias}\n{}\n#undef {name}\n",
                function.source,
                name = function.name
            ));
            let count = function.cases.len();
            let events = function.events[0].len().max(1);
            source.push_str(&format!(
                "static const uint8_t initial_{index}[{count}][64] = {{\n{}\n}};\n",
                bytes_table(function.cases.iter().map(|case| case.initial.clone()))
            ));
            source.push_str(&format!(
                "static const uint8_t final_{index}[{count}][64] = {{\n{}\n}};\n",
                bytes_table(function.native.iter().map(|(_, bytes)| bytes.clone()))
            ));
            source.push_str(&format!(
                "static const uint8_t offsets_{index}[{count}][3] = {{\n{}\n}};\n",
                bytes_table(function.cases.iter().map(|case| case.offsets.to_vec()))
            ));
            source.push_str(&format!(
                "static const uint8_t events_{index}[{count}][{}] = {{\n{}\n}};\n",
                3 * events,
                bytes_table(function.events.iter().map(|events| {
                    let mut row: Vec<u8> = events
                        .iter()
                        .flat_map(|event| [u8::from(event.store), event.offset, event.bytes])
                        .collect();
                    row.resize(3 * events.len().max(1), 0xff);
                    row
                }))
            ));
            setup.push_str(&format!(
                "    case {index}: if (index >= {count}) {{ return 0xdeadbeefU; }} initial = initial_{index}[index]; final = final_{index}[index]; offsets = offsets_{index}[index]; expected = events_{index}[index]; expected_count = {}; break;\n",
                function.events[0].len()
            ));
            let arguments: Vec<_> = function
                .pointers
                .iter()
                .enumerate()
                .map(|(at, &pointer)| {
                    let ty = if pointer { "void *" } else { "uint64_t" };
                    format!("({ty})(memory_bytes + offsets[{at}])")
                })
                .collect();
            calls.push_str(&format!(
                "    case {index}: result = (uint32_t){alias}({}); break;\n",
                arguments.join(", ")
            ));
            for (case, (result, _)) in function.native.iter().enumerate() {
                cases.push(([index as u32, case as u32], *result));
            }
        }
        source.push_str(&format!(
            "__declspec(dllexport) uint32_t func_1000(uint32_t selector, uint32_t index) {{
    const uint8_t *initial, *final, *offsets;
    uint32_t result = 0, i;
    switch (selector) {{
{setup}    default: return 0xdeadbeefU;
    }}
    for (i = 0; i < 64; ++i) {{ memory_bytes[i] = initial[i]; }}
    event_count = event_bad = 0;
    switch (selector) {{
{calls}    }}
    if (event_bad || event_count != expected_count) {{ return 0x0bad0000U | event_count; }}
    for (i = 0; i < 64; ++i) {{ if (memory_bytes[i] != final[i]) {{ return 0x0bad1000U | i; }} }}
    return result;
}}
"
        ));
        assert_win64_c_export_returns(&source, &cases);
        comparisons += cases.len();
    }
    comparisons
}

#[derive(Default)]
struct Coverage {
    exports: usize,
    eligible: usize,
    rendered: usize,
    comparisons: usize,
}

/// Renders each export, and for each C rendering runs the native export, the
/// IR evaluator and the recompiled C on the same cases. With `required`,
/// every export must contain a target operation and render in C.
fn compare_exports(
    python: &Path,
    dll: &Path,
    exports: &[&str],
    required: bool,
    label: &str,
    scratch: &Path,
) -> Coverage {
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(dll).unwrap());
    let mut coverage = Coverage {
        exports: exports.len(),
        ..Coverage::default()
    };
    let mut rendered = Vec::new();
    let mut irs = Vec::new();
    for &name in exports {
        let rva = export_rva(&snapshot, name);
        let ir = snapshot.lift_ir(rva, 1000).unwrap();
        let eligible = target_ops(&ir) != 0;
        coverage.eligible += usize::from(eligible);
        let report = render_native(&snapshot, rva, 1000, Renderer::C);
        println!(
            "{label} {name}: target ops {}, dialect {:?}",
            target_ops(&ir),
            report.dialect
        );
        if required {
            assert!(eligible, "{label} {name} has no scalar move");
            assert_eq!(
                report.dialect,
                Some(Dialect::C),
                "{label} {name}: {:?}\n{}",
                report.warnings,
                report.source
            );
        }
        if report.dialect != Some(Dialect::C) || !eligible {
            if eligible {
                println!("{label} {name}: refusal {}", cli_refusal(dll, rva));
            }
            continue;
        }
        assert_clean_c(&snapshot, rva, &report, name);
        println!("{label} {name}:\n{}", report.source);
        let tree = report.ast.as_ref().unwrap();
        assert!(tree.signature.parameters.len() <= 3, "{name}");
        let pointers = tree
            .signature
            .parameters
            .iter()
            .map(|id| {
                let name = &tree.variables[id.0 as usize].name;
                report.source.contains(&format!("void *{name}"))
            })
            .collect();
        let cases = cases(value_width(&ir).unwrap());
        let events = cases
            .iter()
            .map(|case| {
                let lifted = schedule(&ir, case.offsets);
                if let Some(authored) = masm_schedule(name, case.offsets) {
                    assert_eq!(lifted, authored, "{name} {:?}", case.offsets);
                    authored
                } else {
                    lifted
                }
            })
            .collect();
        rendered.push(Rendered {
            name: tree.signature.name.clone(),
            source: report.source.clone(),
            pointers,
            cases,
            events,
            native: Vec::new(),
        });
        irs.push((name, ir));
    }
    if rendered.is_empty() {
        report_coverage(label, &coverage);
        return coverage;
    }
    let plan: Vec<_> = irs
        .iter()
        .zip(&rendered)
        .map(|((name, _), function)| {
            let cases: Vec<_> = function
                .cases
                .iter()
                .map(|case| (case.initial.clone(), case.offsets))
                .collect();
            (name, cases)
        })
        .collect();
    let plan_path = scratch.join(format!(
        "native-plan-{}.json",
        label.replace(|c: char| !c.is_ascii_alphanumeric(), "-")
    ));
    fs::write(&plan_path, serde_json::to_string(&plan).unwrap()).unwrap();
    let native = checked_output(
        Command::new(python)
            .args(["-I", "-c", NATIVE_SCALAR])
            .arg(dll)
            .arg(&plan_path),
    );
    let native: Vec<Vec<(u32, Vec<u8>)>> = serde_json::from_slice(&native.stdout).unwrap();
    for ((function, outcomes), (_, ir)) in rendered.iter_mut().zip(native).zip(&irs) {
        function.native = outcomes;
        assert_ir_replay(ir, function);
    }
    coverage.rendered = rendered.len();
    coverage.comparisons = assert_rendered(&rendered);
    report_coverage(label, &coverage);
    coverage
}

fn report_coverage(label: &str, coverage: &Coverage) {
    println!(
        "ORIGINAL {label}: {} of {} exports contain a scalar move in the native build; {} render in C",
        coverage.eligible, coverage.exports, coverage.rendered
    );
    println!(
        "EMITTED C REBUILT from {label}: {} functions recompiled and compared at /Od and at /O2, {} event, bit and return comparisons at each",
        coverage.rendered, coverage.comparisons
    );
}

/// MASM source with one procedure per byte fixture.
fn masm_source(fixtures: &[(&str, &[u8])]) -> String {
    let mut source = String::new();
    for (name, _) in fixtures {
        source.push_str(&format!("PUBLIC {name}\n"));
    }
    source.push_str("\n.code\n");
    for (name, code) in fixtures {
        source.push_str(&format!("{name} PROC\n"));
        for line in code.chunks(12) {
            let line: Vec<_> = line.iter().map(|byte| format!("0{byte:02x}h")).collect();
            source.push_str(&format!("    db {}\n", line.join(", ")));
        }
        source.push_str(&format!("{name} ENDP\n\n"));
    }
    source.push_str("END\n");
    source
}

/// The CLI's typed C refusal for one function of a DLL.
fn cli_refusal(dll: &Path, rva: u64) -> serde_json::Value {
    let output = checked_output(Command::new(env!("CARGO_BIN_EXE_aletheia")).arg(dll).args([
        "--c",
        "--addr",
        &rva.to_string(),
    ]));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let section = &report["engines"]["decompiler"];
    assert_eq!(section["value"]["dialect"], "evidence", "{section}");
    section["value"]["refusal"].clone()
}

#[test]
#[ignore = "requires the MSVC x64 C compiler and Windows Python"]
fn win64_c_preview_recompiles_scalar_moves() {
    let Some(cl) = corpus::require_found(msvc::MSVC_X64_CL, msvc::msvc_x64_cl()) else {
        return;
    };
    let Some(python) = env::var_os("ALETHEIA_PYTHON")
        .map(PathBuf::from)
        .or_else(|| corpus::require_tool("python"))
    else {
        return;
    };
    let avx = std::arch::is_x86_feature_detected!("avx2");
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ast_scalar.c");
    let scratch = msvc::new_scratch();
    let mut summary = Vec::new();
    for (flags, tag) in [(&[][..], "SSE"), (&["/arch:AVX2"][..], "AVX2")] {
        if tag == "AVX2" && !avx {
            println!("SKIPPED the AVX2 native build: the host lacks AVX2");
            continue;
        }
        for optimization in ["/O2", "/Od"] {
            let output = scratch
                .path()
                .join(format!("native-{tag}-{}", &optimization[1..]));
            fs::create_dir(&output).unwrap();
            let Some(dll) = corpus::require_found(
                msvc::MSVC_X64_LINK,
                msvc::build_fixture(&cl, &fixture, &output, optimization, false, &[], flags),
            ) else {
                return;
            };
            let label = format!("C fixture {tag} {optimization}");
            // /O2 must keep every export in scope; /Od spills to the stack.
            let coverage = compare_exports(
                &python,
                &dll,
                &C_EXPORTS,
                optimization == "/O2",
                &label,
                scratch.path(),
            );
            summary.push((label, coverage));
        }
    }
    let output = scratch.path().join("native-masm");
    fs::create_dir(&output).unwrap();
    let source = output.join("ast_scalar_moves.asm");
    let mut fixtures: Vec<(&str, &[u8])> = MASM_ADMITTED.to_vec();
    fixtures.extend(MASM_REFUSED.iter().map(|&(name, code, _, _)| (name, code)));
    fixtures.extend(MASM_SCALAR_ABI.iter().map(|&(name, code, _)| (name, code)));
    fs::write(&source, masm_source(&fixtures)).unwrap();
    let names: Vec<_> = fixtures.iter().map(|(name, _)| *name).collect();
    let Some(dll) = corpus::require_found(
        msvc::MSVC_X64_MASM,
        msvc::build_masm_fixture(&cl, &source, &output, &names),
    ) else {
        return;
    };
    let admitted: Vec<_> = MASM_ADMITTED
        .iter()
        .map(|(name, _)| *name)
        .filter(|name| avx || !name.starts_with("vex") && *name != "mixed_forms_32")
        .collect();
    let label = String::from("MASM fixture");
    let coverage = compare_exports(&python, &dll, &admitted, true, &label, scratch.path());
    summary.push((label, coverage));
    // After the C comparisons, so a refusal change cannot hide them.
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&dll).unwrap());
    for (name, _, hook) in MASM_SCALAR_ABI {
        let rva = export_rva(&snapshot, name);
        let report = render_native(&snapshot, rva, 1000, Renderer::C);
        assert_eq!(report.dialect, Some(Dialect::C), "{name}");
        assert!(report.source.contains(hook), "{name}: {}", report.source);
    }
    for (name, _, offset, reason) in MASM_REFUSED {
        let rva = export_rva(&snapshot, name);
        let report = render_native(&snapshot, rva, 1000, Renderer::C);
        assert_eq!(report.dialect, Some(Dialect::Evidence), "{name}");
        let refusal = cli_refusal(&dll, rva);
        let address = snapshot.pe.image_base + rva + offset;
        let expected = if reason == "unsupported_signature" || reason == "partial_frame" {
            serde_json::json!({"code": reason})
        } else {
            serde_json::json!({"code": "scalar_move", "address": address, "reason": reason})
        };
        assert_eq!(refusal, expected, "{name}");
        println!("REFUSED MASM {name}: {refusal}");
    }
    for (label, coverage) in &summary {
        println!(
            "SUMMARY {label}: original eligibility {} of {} exports contain a scalar move; emitted C rebuilt {} functions at /Od and at /O2, {} comparisons at each",
            coverage.eligible, coverage.exports, coverage.rendered, coverage.comparisons
        );
    }
}
