//! Compiler-backed checks for `setcc` in the C preview. `ir_msvc.rs` includes
//! this module so it reuses that file's C recompilation harness
//! (`assert_win64_c_export_returns`, `/Od` and `/O2`) and MSVC fixture
//! support. Native results come from the fixture DLLs themselves: the C
//! fixture built by MSVC, and a MASM fixture for the `test` orderings that
//! MSVC does not emit.
//!
//! The harness passes `uint32_t` arguments only, so a 64-bit operand travels
//! as two halves. The driver joins them (`(uint64_t)a_hi << 32 | a_lo`)
//! before it calls the rendered function.

use super::*;
use aletheia_core::cancellation::Cancellation;
use aletheia_core::decompile::render::TokenKind;

#[path = "bytes.rs"]
mod bytes;

/// The input plan of an export, by operand width.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Inputs {
    /// 32-bit operands: the C preview's structured-golden edge values.
    Int32,
    /// 8- and 16-bit operands: values whose low byte or word orders the
    /// other way round to the full 32-bit value.
    Narrow,
    /// 64-bit operands: values whose low halves order the other way round
    /// to the full value.
    Wide,
}

/// The edge values of the C preview's structured-golden input plan.
const INT32_VALUES: [u32; 16] = [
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
];

/// For example `0x100` against `0x7f`: larger as `uint32_t`, smaller as a
/// byte; `0x1_0000` against `0xffff`: larger, but `0 > -1` as `int16_t`.
const NARROW_VALUES: [u32; 16] = [
    0,
    1,
    0x7f,
    0x80,
    0xff,
    0x100,
    0x17f,
    0x1ff,
    0x7fff,
    0x8000,
    0xffff,
    0x1_0000,
    0x1_7fff,
    0x1_8000,
    0x8000_0080,
    u32::MAX,
];

/// For example `0x1_0000_0000` against `0xffff_ffff`, `INT64_MIN` against 1,
/// and `INT64_MIN` against `INT64_MAX`.
const WIDE_VALUES: [u64; 14] = [
    0,
    1,
    0x7fff_ffff,
    0x8000_0000,
    0xffff_ffff,
    0x1_0000_0000,
    0x1_0000_0001,
    0x1234_5678_0000_0002,
    0x7fff_ffff_ffff_ffff,
    0x8000_0000_0000_0000,
    0x8000_0000_0000_0001,
    0xffff_ffff_0000_0000,
    0xffff_ffff_8000_0000,
    u64::MAX,
];

impl Inputs {
    const ALL: [Self; 3] = [Self::Int32, Self::Narrow, Self::Wide];

    fn pairs(self) -> Vec<[u64; 2]> {
        let values: Vec<u64> = match self {
            Self::Int32 => INT32_VALUES.into_iter().map(u64::from).collect(),
            Self::Narrow => NARROW_VALUES.into_iter().map(u64::from).collect(),
            Self::Wide => WIDE_VALUES.to_vec(),
        };
        values
            .iter()
            .flat_map(|&a| values.iter().map(move |&b| [a, b]))
            .collect()
    }
}

/// Exports of `ast_setcc.c` that must contain exactly one setcc and render in
/// C at `/O2`, with their input plans.
const FIXTURE_EXPORTS: [(&str, Inputs); 36] = [
    ("set_equal", Inputs::Int32),
    ("set_not_equal", Inputs::Int32),
    ("set_less", Inputs::Int32),
    ("set_less_equal", Inputs::Int32),
    ("set_greater", Inputs::Int32),
    ("set_greater_equal", Inputs::Int32),
    ("set_below", Inputs::Int32),
    ("set_below_equal", Inputs::Int32),
    ("set_above", Inputs::Int32),
    ("set_above_equal", Inputs::Int32),
    ("set_less_than_constant", Inputs::Int32),
    ("set_bits_clear", Inputs::Int32),
    ("set_positive", Inputs::Int32),
    ("set_not_positive", Inputs::Int32),
    ("set_less_plus", Inputs::Int32),
    ("set_test_below_equal", Inputs::Int32),
    ("set_test_above", Inputs::Int32),
    ("set_byte_equal", Inputs::Narrow),
    ("set_equal_16", Inputs::Narrow),
    ("set_less_16", Inputs::Narrow),
    ("set_less_equal_16", Inputs::Narrow),
    ("set_below_16", Inputs::Narrow),
    ("set_above_16", Inputs::Narrow),
    ("set_less_8", Inputs::Narrow),
    ("set_greater_8", Inputs::Narrow),
    ("set_below_equal_8", Inputs::Narrow),
    ("set_above_equal_8", Inputs::Narrow),
    ("set_test_above_16", Inputs::Narrow),
    ("set_test_less_equal_8", Inputs::Narrow),
    ("set_less_64", Inputs::Wide),
    ("set_greater_equal_64", Inputs::Wide),
    ("set_below_64", Inputs::Wide),
    ("set_above_64", Inputs::Wide),
    ("set_test_greater_64", Inputs::Wide),
    ("set_test_below_equal_64", Inputs::Wide),
    ("set_test_above_64", Inputs::Wide),
];

const BYTE_STORES: [&str; 2] = ["store_less", "store_below"];

/// `test` + `setl`/`setge`. MSVC 19.44 at `/O2` computes a signed
/// `(a & b) < 0` or `>= 0` with `shr` (or `not` and `shr`), never with
/// these, so they are assembled by hand and run natively.
const MASM_SOURCE: &str = "\
PUBLIC test_less_32
PUBLIC test_greater_equal_32
PUBLIC test_less_8
PUBLIC test_greater_equal_16
PUBLIC test_less_64
PUBLIC test_greater_equal_64
PUBLIC entry_accumulator_less

.code
test_less_32 PROC
    xor eax, eax
    test ecx, edx
    setl al
    ret
test_less_32 ENDP

test_greater_equal_32 PROC
    xor eax, eax
    test ecx, edx
    setge al
    ret
test_greater_equal_32 ENDP

test_less_8 PROC
    xor eax, eax
    test cl, dl
    setl al
    ret
test_less_8 ENDP

test_greater_equal_16 PROC
    xor eax, eax
    test cx, dx
    setge al
    ret
test_greater_equal_16 ENDP

test_less_64 PROC
    xor eax, eax
    test rcx, rdx
    setl al
    ret
test_less_64 ENDP

test_greater_equal_64 PROC
    xor eax, eax
    test rcx, rdx
    setge al
    ret
test_greater_equal_64 ENDP

entry_accumulator_less PROC
    cmp ecx, edx
    setl al
    movzx eax, al
    ret
entry_accumulator_less ENDP

END
";

const MASM_EXPORTS: [(&str, Inputs); 7] = [
    ("test_less_32", Inputs::Int32),
    ("test_greater_equal_32", Inputs::Int32),
    ("test_less_8", Inputs::Narrow),
    ("test_greater_equal_16", Inputs::Narrow),
    ("test_less_64", Inputs::Wide),
    ("test_greater_equal_64", Inputs::Wide),
    ("entry_accumulator_less", Inputs::Int32),
];

/// The narrow and wide plans must contain pairs that a compare at the wrong
/// width gets wrong, or they would not test the width at all.
fn assert_width_sensitive() {
    let narrow = Inputs::Narrow.pairs();
    for bits in [8, 16] {
        let shift = 32 - bits;
        let signed = |value: u64| ((value as u32) << shift) as i32 >> shift;
        let unsigned = |value: u64| (value as u32) << shift >> shift;
        let signed_flips = narrow
            .iter()
            .filter(|&&[a, b]| (signed(a) < signed(b)) != ((a as i32) < (b as i32)))
            .count();
        let unsigned_flips = narrow
            .iter()
            .filter(|&&[a, b]| (unsigned(a) < unsigned(b)) != ((a as u32) < (b as u32)))
            .count();
        println!(
            "{bits}-bit plan: {signed_flips} signed and {unsigned_flips} unsigned pairs order differently at 32 bits"
        );
        assert!(signed_flips > 0 && unsigned_flips > 0, "{bits}");
    }
    let wide = Inputs::Wide.pairs();
    let signed_flips = wide
        .iter()
        .filter(|&&[a, b]| ((a as i64) < (b as i64)) != ((a as i32) < (b as i32)))
        .count();
    let unsigned_flips = wide
        .iter()
        .filter(|&&[a, b]| (a < b) != ((a as u32) < (b as u32)))
        .count();
    println!(
        "64-bit plan: {signed_flips} signed and {unsigned_flips} unsigned pairs order differently at 32 bits"
    );
    assert!(signed_flips > 0 && unsigned_flips > 0);
}

fn machine_identifier(name: &str) -> bool {
    const NAMES: [&str; 46] = [
        "flags", "eflags", "rflags", "rip", "eip", "rax", "eax", "ax", "al", "ah", "rcx", "ecx",
        "cx", "cl", "ch", "rdx", "edx", "dx", "dl", "dh", "rbx", "ebx", "bx", "bl", "bh", "rsp",
        "esp", "sp", "spl", "rbp", "ebp", "bp", "bpl", "rsi", "esi", "si", "sil", "rdi", "edi",
        "di", "dil", "xmm0", "xmm1", "ymm0", "zmm0", "st0",
    ];
    if NAMES.contains(&name) {
        return true;
    }
    name.strip_prefix('r').is_some_and(|number| {
        number
            .trim_end_matches(['b', 'w', 'd'])
            .parse::<u8>()
            .is_ok_and(|number| (8..=15).contains(&number))
    })
}

/// Checks every C rendering the way the corpus preview audit does: a valid
/// AST, origins on every line, and no register or flag names in C tokens.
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
    for instruction in &ir.instructions {
        if matches!(instruction.operation, Operation::SetCondition { .. }) {
            let va = instruction.source.va;
            assert!(
                report
                    .source_locations
                    .iter()
                    .any(|location| location.address == va),
                "{name}: no line for {va:#x}\n{}",
                report.source
            );
        }
    }
}

fn setcc_count(snapshot: &AnalysisSnapshot, rva: u64) -> usize {
    snapshot
        .lift_ir(rva, 1000)
        .unwrap()
        .instructions
        .iter()
        .filter(|instruction| matches!(instruction.operation, Operation::SetCondition { .. }))
        .count()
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

/// One rendered function, renamed for the combined translation unit, and the
/// `case` body that runs it on the selected input pair `a`, `b`.
struct Rendered {
    source: String,
    body: String,
}

fn rename(report: &DecompiledFunction, alias: &str, body: String) -> Rendered {
    let name = &report.ast.as_ref().unwrap().signature.name;
    Rendered {
        source: format!("#define {name} {alias}\n{}\n#undef {name}\n", report.source),
        body,
    }
}

/// The harness arguments for one case: the selector, then each operand as
/// one `uint32_t` (`N == 3`) or as its low and high halves (`N == 5`).
fn arguments<const N: usize>(selector: u32, [a, b]: [u64; 2]) -> [u32; N] {
    let mut row = [selector; N];
    if N == 5 {
        row[1..].copy_from_slice(&[a as u32, (a >> 32) as u32, b as u32, (b >> 32) as u32]);
    } else {
        row[1..].copy_from_slice(&[a as u32, b as u32]);
    }
    row
}

/// Recompiles rendered functions behind a selector with the shared harness
/// (`/Od` and `/O2`). `expected` holds each function's results for
/// `inputs.pairs()`, in order. Returns the return comparisons made at each
/// optimization level.
fn assert_rendered(
    prefix: &str,
    functions: &[Rendered],
    inputs: Inputs,
    expected: &[u32],
) -> usize {
    match inputs {
        Inputs::Wide => assert_rendered_with::<5>(prefix, functions, inputs, expected),
        Inputs::Int32 | Inputs::Narrow => {
            assert_rendered_with::<3>(prefix, functions, inputs, expected)
        }
    }
}

fn assert_rendered_with<const N: usize>(
    prefix: &str,
    functions: &[Rendered],
    inputs: Inputs,
    expected: &[u32],
) -> usize {
    let pairs = inputs.pairs();
    assert_eq!(expected.len(), functions.len() * pairs.len());
    // The harness passes every case on one command line. Keep each
    // recompilation to at most three functions and well under the limit.
    let per_function = serde_json::to_string(
        &pairs
            .iter()
            .map(|&pair| arguments::<N>(u32::MAX, pair).to_vec())
            .collect::<Vec<_>>(),
    )
    .unwrap()
    .len();
    let per_build = (20_000 / per_function).clamp(1, 3);
    let mut comparisons = 0;
    for (group, chunk) in functions.chunks(per_build).enumerate() {
        let first = group * per_build;
        let cases: Vec<([u32; N], u32)> = (0..chunk.len())
            .flat_map(|selector| {
                pairs
                    .iter()
                    .map(move |&pair| arguments::<N>(selector as u32, pair))
            })
            .zip(expected[first * pairs.len()..].iter().copied())
            .collect();
        let mut source = String::from(
            "typedef __int64 int64_t;\ntypedef short int16_t;\ntypedef unsigned short uint16_t;\ntypedef signed char int8_t;\n",
        );
        source.push_str(prefix);
        let mut driver = if N == 5 {
            String::from(
                "__declspec(dllexport) uint32_t func_1000(uint32_t selector, uint32_t a_lo, uint32_t a_hi, uint32_t b_lo, uint32_t b_hi) {\n    uint64_t a = (uint64_t)a_hi << 32 | a_lo;\n    uint64_t b = (uint64_t)b_hi << 32 | b_lo;\n",
            )
        } else {
            String::from(
                "__declspec(dllexport) uint32_t func_1000(uint32_t selector, uint32_t a, uint32_t b) {\n",
            )
        };
        driver.push_str(
            "    uint32_t result;\n    (void)a; (void)b; (void)result;\n    switch (selector) {\n",
        );
        for (index, function) in chunk.iter().enumerate() {
            source.push_str(&function.source);
            // Each body gets its own block so declarations in different cases
            // do not collide in the shared switch scope (C2374 otherwise).
            driver.push_str(&format!("    case {index}: {{ {} }}\n", function.body));
        }
        driver.push_str("    }\n    return 0xdeadbeefU;\n}\n");
        source.push_str(&driver);
        println!(
            "{inputs:?} functions {first}..{}: {} comparisons",
            first + chunk.len(),
            cases.len()
        );
        assert_win64_c_export_returns(&source, &cases);
        comparisons += cases.len();
    }
    comparisons
}

/// Calls each export on every pair with full 64-bit argument registers (a
/// 32-bit callee reads only the low halves).
const NATIVE_SETCC: &str = r#"
import ctypes, json, sys
fixture = ctypes.WinDLL(sys.argv[1])
names, inputs = json.loads(sys.argv[2]), json.loads(sys.argv[3])
results = []
for name in names:
    function = getattr(fixture, name)
    function.argtypes = (ctypes.c_uint64,) * 2
    function.restype = ctypes.c_uint32
    results.extend(function(a, b) for a, b in inputs)
print(json.dumps(results))
"#;

/// What one native DLL contributed.
#[derive(Default)]
struct Coverage {
    exports: usize,
    with_setcc: usize,
    rendered: usize,
    comparisons: usize,
}

/// Renders each export, recompiles every C rendering at `/Od` and `/O2`, and
/// compares its results with the native export's on the export's input plan.
/// With `required`, every export must contain exactly one setcc and render in
/// C.
fn compare_exports(
    python: &Path,
    dll: &Path,
    snapshot: &AnalysisSnapshot,
    exports: &[(&str, Inputs)],
    required: bool,
    label: &str,
) -> Coverage {
    let mut coverage = Coverage {
        exports: exports.len(),
        ..Coverage::default()
    };
    for inputs in Inputs::ALL {
        let mut rendered = Vec::new();
        let mut names = Vec::new();
        for &(name, _) in exports.iter().filter(|&&(_, plan)| plan == inputs) {
            let entry = export_rva(snapshot, name);
            let setcc = setcc_count(snapshot, entry);
            coverage.with_setcc += usize::from(setcc != 0);
            let report = render_native(snapshot, entry, 1000, Renderer::C);
            if required {
                // The fixture must keep exercising setcc under this compiler.
                assert_eq!(setcc, 1, "{label} {name} has {setcc} setcc");
                assert_eq!(
                    report.dialect,
                    Some(Dialect::C),
                    "{label} {name}: {:?}\n{}",
                    report.warnings,
                    report.source
                );
            }
            if report.dialect != Some(Dialect::C) {
                continue;
            }
            assert_clean_c(snapshot, entry, &report, name);
            let tree = report.ast.as_ref().unwrap();
            assert!(tree.signature.parameters.len() <= 2, "{name}");
            let arguments: Vec<_> = tree
                .signature
                .parameters
                .iter()
                .zip(["a", "b"])
                .map(|(parameter, input)| {
                    let width = tree.variables[parameter.0 as usize].width;
                    if inputs == Inputs::Wide {
                        // A 64-bit operand must reach C as a 64-bit parameter.
                        assert_eq!(width, Some(Width::W64), "{name}\n{}", report.source);
                        input.to_owned()
                    } else if width == Some(Width::W64) {
                        format!("(uint64_t)(int64_t)(int32_t){input}")
                    } else {
                        input.to_owned()
                    }
                })
                .collect();
            let alias = format!("rendered_{}", rendered.len());
            let body = format!("return (uint32_t){alias}({});", arguments.join(", "));
            println!("{label} {name}:\n{}", report.source);
            rendered.push(rename(&report, &alias, body));
            names.push(name);
        }
        if rendered.is_empty() {
            continue;
        }
        let pairs = inputs.pairs();
        let native = checked_output(
            Command::new(python)
                .args(["-I", "-c", NATIVE_SETCC])
                .arg(dll)
                .arg(serde_json::to_string(&names).unwrap())
                .arg(serde_json::to_string(&pairs).unwrap()),
        );
        let expected: Vec<u32> = serde_json::from_slice(&native.stdout).unwrap();
        for name in &names {
            println!(
                "{label} {name}: {} native comparisons ({inputs:?} plan) at /Od and at /O2",
                pairs.len()
            );
        }
        coverage.comparisons += assert_rendered("", &rendered, inputs, &expected);
        coverage.rendered += rendered.len();
    }
    println!(
        "ORIGINAL {label}: {} of {} exports contain a setcc in the native build; {} render in C",
        coverage.with_setcc, coverage.exports, coverage.rendered
    );
    println!(
        "EMITTED C REBUILT from {label}: {} functions recompiled and compared at /Od and at /O2, {} return comparisons at each",
        coverage.rendered, coverage.comparisons
    );
    coverage
}

fn assert_byte_stores(python: &Path, dll: &Path, snapshot: &AnalysisSnapshot) {
    const NATIVE: &str = r#"
import ctypes, json, sys
fixture = ctypes.WinDLL(sys.argv[1])
names, inputs = json.loads(sys.argv[2]), json.loads(sys.argv[3])
results = []
for name in names:
    function = getattr(fixture, name)
    function.argtypes = (ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p)
    function.restype = ctypes.c_uint32
    for a, b in inputs:
        data = (ctypes.c_uint8 * 3)(0xA5, 0xCD, 0x5A)
        value = function(a, b, ctypes.addressof(data) + 1)
        assert (data[0], data[2]) == (0xA5, 0x5A)
        assert value == data[1]
        results.append(data[1])
print(json.dumps(results))
"#;
    const STORE: &str = r#"
static uint8_t bytes[3];
static unsigned writes, invalid;
void store_u8(uint64_t address, uint8_t value) {
    ++writes;
    if (address == (uint64_t)(bytes + 1)) bytes[1] = value;
    else invalid = 1;
}
"#;
    let mut projected = Vec::new();
    for name in BYTE_STORES {
        let entry = export_rva(snapshot, name);
        let view = render_native(snapshot, entry, 1000, Renderer::C);
        assert_eq!(setcc_count(snapshot, entry), 1, "{name}");
        assert_eq!(view.dialect, Some(Dialect::C), "{name}\n{}", view.source);
        assert!(view.source.starts_with("uint32_t "));
        let ty = if view.source.lines().next().unwrap().contains("void *arg3") {
            "void *"
        } else {
            "uint64_t"
        };
        let alias = format!("rendered_{name}");
        let body = format!(
            "bytes[0] = 0xa5; bytes[1] = 0xcd; bytes[2] = 0x5a; writes = invalid = 0; \
             uint32_t observed_bit = {alias}(a, b, ({ty})(bytes + 1)); \
             return writes == 1 && !invalid && bytes[0] == 0xa5 && bytes[2] == 0x5a && observed_bit == bytes[1] ? bytes[1] : 0xffffffffU;"
        );
        projected.push(rename(&view, &alias, body));
    }
    let inputs = Inputs::Int32;
    let native = checked_output(
        Command::new(python)
            .args(["-I", "-c", NATIVE])
            .arg(dll)
            .arg(serde_json::to_string(&BYTE_STORES).unwrap())
            .arg(serde_json::to_string(&inputs.pairs()).unwrap()),
    );
    let expected: Vec<u32> = serde_json::from_slice(&native.stdout).unwrap();
    let count = assert_rendered(STORE, &projected, inputs, &expected);
    println!(
        "setcc byte stores: {count} guarded native memory comparisons at each recompile level"
    );
}

#[test]
#[ignore = "requires the MSVC x64 C compiler and Windows Python"]
fn win64_c_preview_recompiles_known_source_setcc() {
    let Some(cl) = corpus::require_found(msvc::MSVC_X64_CL, msvc::msvc_x64_cl()) else {
        return;
    };
    let Some(python) = env::var_os("ALETHEIA_PYTHON")
        .map(PathBuf::from)
        .or_else(|| corpus::require_tool("python"))
    else {
        return;
    };
    assert_width_sensitive();
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ast_setcc.c");
    let scratch = msvc::new_scratch();
    let mut summary = Vec::new();
    for optimization in ["/O2", "/Od"] {
        let output = scratch.join(format!("native-{}", &optimization[1..]));
        fs::create_dir(&output).unwrap();
        let Some(dll) = corpus::require_found(
            msvc::MSVC_X64_LINK,
            msvc::build_fixture(&cl, &fixture, &output, optimization, false, &[], &[]),
        ) else {
            return;
        };
        let snapshot = AnalysisSnapshot::from_bytes(fs::read(&dll).unwrap());
        let label = format!("C fixture {optimization}");
        let coverage = compare_exports(
            &python,
            &dll,
            &snapshot,
            &FIXTURE_EXPORTS,
            optimization == "/O2",
            &label,
        );
        if optimization == "/O2" {
            assert_byte_stores(&python, &dll, &snapshot);
            let name = "store_less_and_equal";
            let entry = export_rva(&snapshot, name);
            let report = render_native(&snapshot, entry, 1000, Renderer::C);
            assert_eq!(setcc_count(&snapshot, entry), 2, "{name}");
            assert_eq!(
                report.dialect,
                Some(Dialect::Evidence),
                "{name} (shared flags)\n{}",
                report.source
            );
        }
        summary.push((label, coverage));
    }
    let output = scratch.join("native-masm");
    fs::create_dir(&output).unwrap();
    let source = output.join("ast_setcc_test.asm");
    fs::write(&source, MASM_SOURCE).unwrap();
    let names = MASM_EXPORTS.map(|(name, _)| name);
    let Some(dll) = corpus::require_found(
        msvc::MSVC_X64_MASM,
        msvc::build_masm_fixture(&cl, &source, &output, &names),
    ) else {
        return;
    };
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&dll).unwrap());
    let label = String::from("MASM fixture");
    let coverage = compare_exports(&python, &dll, &snapshot, &MASM_EXPORTS, true, &label);
    summary.push((label, coverage));
    for (label, coverage) in &summary {
        println!(
            "SUMMARY {label}: original eligibility {} of {} exports contain a setcc; emitted C rebuilt {} functions at /Od and at /O2, {} comparisons at each",
            coverage.with_setcc, coverage.exports, coverage.rendered, coverage.comparisons
        );
    }
}

const BYTE_SUPPORT: &str = r#"
static const uint64_t base = 0x100004000ULL;
static uint32_t word, reads, writes, invalid;
static uint8_t stored;
uint32_t load_u32(uint64_t address) {
    invalid |= address != base;
    ++reads;
    return word;
}
void store_u8(uint64_t address, uint8_t value) {
    invalid |= address != base;
    ++writes;
    stored = value;
}
"#;

#[test]
#[ignore = "requires the MSVC x64 C compiler and Windows Python"]
fn win64_c_preview_recompiles_setcc_byte_forms() {
    type Expected = fn(u32, u32) -> u32;
    let less: Expected = |a, b| u32::from((a as i32) < (b as i32));
    let register: [(&[u8], Expected); 5] = [
        (bytes::MOVZX_LESS, less),
        (bytes::CLOBBERED_LESS, |a, b| {
            u32::from((a as i32) < (b as i32)) + 5
        }),
        (bytes::PARTIAL_WRITE_IN_GAP, |a, b| {
            u32::from((a as i32) < (b as i32)).wrapping_add((a & !0xff) | 0x7f)
        }),
        (bytes::HIGH_BYTE_GREATER, |a, b| {
            (u32::from((a as i32) > (b as i32)) << 8).wrapping_add(a)
        }),
        (bytes::TEST_SIGN, |a, _| u32::from((a as i32) < 0)),
    ];
    let mut rendered = Vec::new();
    let mut expected: Vec<Expected> = Vec::new();
    for (index, (code, function)) in register.into_iter().enumerate() {
        let report = memory_fixture_report(code);
        let arity = report.ast.as_ref().unwrap().signature.parameters.len();
        let arguments = ["a", "b"][..arity].join(", ");
        let alias = format!("rendered_{index}");
        println!("{alias}:\n{}", report.source);
        // No register form touches memory.
        let body = format!(
            "reads = writes = invalid = 0; result = {alias}({arguments}); return reads || writes ? ~result : result;"
        );
        rendered.push(rename(&report, &alias, body));
        expected.push(function);
    }
    let pointer = |report: &DecompiledFunction, parameter: &str| {
        if report.source.contains(&format!("void *{parameter}")) {
            "(void *)base"
        } else {
            "base"
        }
    };
    // The memory operand is read exactly once.
    let operand = memory_fixture_report(bytes::MEMORY_OPERAND_BELOW);
    println!("rendered_operand:\n{}", operand.source);
    let body = format!(
        "reads = writes = invalid = 0; word = a; result = rendered_operand({}, b); return reads != 1 || writes || invalid ? ~result : result;",
        pointer(&operand, "arg1")
    );
    rendered.push(rename(&operand, "rendered_operand", body));
    expected.push(|a, b| u32::from(a < b));
    // The memory destination is written exactly once.
    let destination = memory_fixture_report(bytes::MEMORY_DESTINATION_LESS);
    println!("rendered_destination:\n{}", destination.source);
    let body = format!(
        "reads = writes = invalid = 0; stored = 0xaa; rendered_destination(a, b, {}); return reads || writes != 1 || invalid ? 0xbad : stored;",
        pointer(&destination, "arg3")
    );
    rendered.push(rename(&destination, "rendered_destination", body));
    expected.push(less);
    let via_accumulator = memory_fixture_report(bytes::ENTRY_ACCUMULATOR_STORE);
    println!("rendered_accumulator_store:\n{}", via_accumulator.source);
    let body = format!(
        "reads = writes = invalid = 0; stored = 0xaa; result = rendered_accumulator_store(a, b, {}); return reads || writes != 1 || invalid || result != stored ? 0xbad : stored;",
        pointer(&via_accumulator, "arg3")
    );
    rendered.push(rename(&via_accumulator, "rendered_accumulator_store", body));
    expected.push(less);
    let expected: Vec<u32> = expected
        .iter()
        .flat_map(|function| {
            Inputs::Int32
                .pairs()
                .into_iter()
                .map(|[a, b]| function(a as u32, b as u32))
        })
        .collect();
    let comparisons = assert_rendered(BYTE_SUPPORT, &rendered, Inputs::Int32, &expected);
    println!(
        "EMITTED C REBUILT from byte forms: {} functions recompiled and compared at /Od and at /O2, {comparisons} return comparisons at each",
        rendered.len()
    );
}

fn memory_fixture_report(code: &[u8]) -> DecompiledFunction {
    let mut image = pe_builder::PeBuilder::pe32_plus();
    let text = image.section(".text", code, pe_builder::CODE);
    let snapshot = AnalysisSnapshot::from_bytes(image.entry(text, 0).build().bytes);
    let entry = u64::from(pe_builder::SECTION_ALIGNMENT);
    let report = render_native(&snapshot, entry, 64, Renderer::C);
    assert_eq!(
        report.dialect,
        Some(Dialect::C),
        "{:?}\n{}",
        report.warnings,
        report.source
    );
    assert_clean_c(&snapshot, entry, &report, "byte fixture");
    report
}
