//! Devirtualization ladder fixtures built with MSVC (suite plan T12-P3).
//!
//! Rung 1a is `tests/fixtures/devirt/avm_r.c`, a benign central-switch
//! register VM, with its plain twin `avm_r_plain` exported from the same DLL.
//! `gen_avm.py` assembles the VM program into generated includes and writes
//! the rung truth (the fields of T17's `truth.vm` section, master plan D24)
//! from the link `/MAP` file. Every generated file lives in the test's scratch
//! directory and is removed with it.
//!
//! The DLL is a Tier A fixture (master plan S1): built in this run from
//! in-repo source as `/DLL /NOENTRY` with no imports and no TLS, checked for
//! all three before it is loaded, and loaded only by a `python -I` child
//! that first checks its SHA-256. Both exports are then called through
//! `ctypes`, as `ir_msvc.rs` does.
//!
//! The DLL build is local to this file rather than `msvc::build_fixture`,
//! because rung 1a needs `/I` for the generated includes and `/MAP` for the
//! truth, which the shared helper does not pass. Tool location, scratch
//! directories, and `NOT RUN` skips come from the shared `msvc.rs` and
//! `corpus.rs` helpers.
//!
//! The MSVC test is `#[ignore]`; run it with
//! `cargo test -p aletheia-core --test devirt_msvc -- --ignored`. The
//! generator tests need only Python and run by default. Each test prints
//! `NOT RUN` and returns when a tool it needs is absent.

#![cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]

use aletheia_core::analysis::AnalysisSnapshot;
use aletheia_core::cancellation::Cancellation;
use aletheia_core::ir::{Function, Operation, Target};
use iced_x86::{Decoder, DecoderOptions, Mnemonic, OpKind, Register};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::{env, fs};

#[path = "../../test-support/corpus.rs"]
mod corpus;
#[path = "../../test-support/msvc.rs"]
mod msvc;

const INTERPRETER: &str = "avm_r_run";
const PLAIN_TWIN: &str = "avm_r_plain";
const BYTECODE: &str = "avm_r_bytecode";
const RECORD_BYTES: usize = 4;
const SHR_AMOUNT: u32 = 5;
/// Inputs per behavior comparison (T12-P3 acceptance).
const INPUTS: usize = 256;
/// Instructions `lift_ir` may decode per function.
const LIFT_BUDGET: u32 = 2_000;
/// Every mnemonic of the rung 1a ISA, as `gen_avm.py` names it.
const MNEMONICS: [&str; 14] = [
    "add", "addi", "and", "halt", "jltu", "jmp", "jnz", "ldi", "mov", "mul", "or", "shr", "sub",
    "xor",
];

// ---------------------------------------------------------------------------
// Rung truth, as gen_avm.py writes it. Unknown fields are refused, so a field
// the generator adds without this struct (or T17's truth types) fails here.

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TruthDocument {
    format: String,
    version: u32,
    variant: String,
    source: String,
    vm: VmTruth,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct VmTruth {
    rung: String,
    form: String,
    confidence: String,
    image_base: u64,
    entry: SymbolAddress,
    dispatcher: Dispatcher,
    roles: Roles,
    bytecode: Bytecode,
    opcode_map: Vec<OpcodeEntry>,
    handlers: Vec<Handler>,
    listing: Vec<ListingEntry>,
    vcfg: VirtualCfg,
    source_function: SourceFunction,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct SymbolAddress {
    symbol: String,
    rva: u32,
    va: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Dispatcher {
    function: String,
    rva: u32,
    va: u64,
    site: Option<u64>,
    confidence: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Roles {
    vip: VipRole,
    vsp: Option<StackRole>,
    context: ContextRole,
    keys: Vec<KeyRole>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct VipRole {
    name: String,
    unit: String,
    record_bytes: u32,
}

/// Shape only: rung 1a (a register VM) has no VSP; rungs 1b and 1c do.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct StackRole {
    name: String,
    slot_bytes: u32,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ContextRole {
    name: String,
    slots: u32,
    slot_bytes: u32,
}

/// Shape only: rung 1a has no operand keys; rung 1c does.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct KeyRole {
    name: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Bytecode {
    symbol: String,
    rva: u32,
    va: u64,
    size: u32,
    record_bytes: u32,
    records: u32,
    sha256: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OpcodeEntry {
    opcode: u8,
    mnemonic: String,
    form: String,
    class: String,
    handler: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Handler {
    label: String,
    rva: u32,
    va: u64,
    class: String,
    opcodes: Vec<u8>,
    source: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ListingEntry {
    index: u32,
    offset: u32,
    length: u32,
    bytes: String,
    opcode: u8,
    mnemonic: String,
    class: String,
    operands: Vec<ListingOperand>,
    text: String,
}

#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ListingOperand {
    kind: OperandKind,
    value: u32,
}

#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum OperandKind {
    Reg,
    Imm,
    Target,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct VirtualCfg {
    entry: u32,
    blocks: Vec<VirtualBlock>,
    edges: Vec<VirtualEdge>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct VirtualBlock {
    start: u32,
    end: u32,
    records: u32,
    exit: bool,
}

#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
struct VirtualEdge {
    from: u32,
    to: u32,
    kind: EdgeKind,
}

#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
enum EdgeKind {
    Fallthrough,
    Taken,
    Jump,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceFunction {
    file: String,
    sha256: String,
    interpreter: SymbolAddress,
    plain_twin: SymbolAddress,
    inputs: Vec<String>,
    max_steps: u32,
    fault: u32,
}

// ---------------------------------------------------------------------------
// Test-side references, written from the ISA description in gen_avm.py and
// avm_r.c, not from either implementation.

/// The rung 1a program written directly in Rust.
fn plain_reference(mut x: u32, mut y: u32) -> u32 {
    let mut acc: u32 = 5381;
    for _ in 0..8 {
        acc = acc.wrapping_mul(33);
        acc = acc.wrapping_add(x ^ y);
        acc ^= acc >> 5;
        x = x.wrapping_add(59);
        y = if y & 1 != 0 {
            y.wrapping_add(acc)
        } else {
            (y | acc).wrapping_sub(x)
        };
    }
    if acc >= y {
        acc ^= y;
    }
    acc
}

/// Runs rung 1a bytecode with the opcode map `opcodes` (opcode byte to
/// mnemonic). Bounded by `max_steps`; never indexes outside `code`.
fn run_bytecode(
    code: &[u8],
    opcodes: &BTreeMap<u8, String>,
    x: u32,
    y: u32,
    max_steps: u32,
) -> Result<u32, String> {
    let mut reg = [0_u32; 8];
    reg[0] = x;
    reg[1] = y;
    let mut vip = 0_usize;
    for _ in 0..max_steps {
        let start = vip
            .checked_mul(RECORD_BYTES)
            .ok_or_else(|| format!("vip {vip} overflows"))?;
        let insn = code
            .get(start..start + RECORD_BYTES)
            .ok_or_else(|| format!("vip {vip} is outside the program"))?;
        let (a, b, c) = (
            usize::from(insn[1] & 7),
            usize::from(insn[2] & 7),
            usize::from(insn[3] & 7),
        );
        let imm16 = u32::from(insn[2]) | (u32::from(insn[3]) << 8);
        let next = vip + 1;
        let mnemonic = opcodes
            .get(&insn[0])
            .ok_or_else(|| format!("opcode {:#04x} at vip {vip} is unmapped", insn[0]))?;
        vip = match mnemonic.as_str() {
            "halt" => return Ok(reg[a]),
            "ldi" => {
                reg[a] = imm16;
                next
            }
            "mov" => {
                reg[a] = reg[b];
                next
            }
            "add" => {
                reg[a] = reg[b].wrapping_add(reg[c]);
                next
            }
            "addi" => {
                reg[a] = reg[b].wrapping_add(u32::from(insn[3]));
                next
            }
            "sub" => {
                reg[a] = reg[b].wrapping_sub(reg[c]);
                next
            }
            "xor" => {
                reg[a] = reg[b] ^ reg[c];
                next
            }
            "and" => {
                reg[a] = reg[b] & reg[c];
                next
            }
            "or" => {
                reg[a] = reg[b] | reg[c];
                next
            }
            "mul" => {
                reg[a] = reg[b].wrapping_mul(reg[c]);
                next
            }
            "shr" => {
                reg[a] = reg[b] >> SHR_AMOUNT;
                next
            }
            "jnz" if reg[a] != 0 => imm16 as usize,
            "jltu" if reg[a] < reg[b] => usize::from(insn[3]),
            "jnz" | "jltu" => next,
            "jmp" => imm16 as usize,
            other => return Err(format!("mnemonic {other:?} has no reference semantics")),
        };
    }
    Err(format!("no halt within {max_steps} steps"))
}

/// 256 deterministic `(x, y)` pairs: every pair of 12 edge values, then a
/// fixed-seed LCG.
fn inputs() -> Vec<(u32, u32)> {
    const EDGES: [u32; 12] = [
        0,
        1,
        2,
        0x3b,
        0x7f,
        0x80,
        0xff,
        0x1505,
        0x7fff_ffff,
        0x8000_0000,
        0xffff_fffe,
        u32::MAX,
    ];
    let mut pairs: Vec<_> = EDGES
        .iter()
        .flat_map(|&x| EDGES.iter().map(move |&y| (x, y)))
        .collect();
    let mut state: u64 = 0x7431_2a5c_0d1e_9b11;
    while pairs.len() < INPUTS {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        pairs.push(((state >> 32) as u32, (state >> 7) as u32));
    }
    pairs
}

// ---------------------------------------------------------------------------
// Tools and the generator.

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/devirt")
}

/// `ALETHEIA_PYTHON`, or `python` on `PATH`, or a `NOT RUN` skip.
#[track_caller]
fn python() -> Option<PathBuf> {
    env::var_os("ALETHEIA_PYTHON")
        .filter(|path| !path.is_empty())
        .map(PathBuf::from)
        .or_else(|| corpus::require_tool("python"))
}

fn run(command: &mut Command) -> Output {
    command
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|error| panic!("{command:?} could not start: {error}"))
}

fn checked(command: &mut Command) -> Output {
    let output = run(command);
    assert!(
        output.status.success(),
        "{command:?} exited {}\n{}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

/// Runs `gen_avm.py` isolated (`-I`) with `args`.
fn generator(python: &Path, args: &[&std::ffi::OsStr]) -> Command {
    let mut command = Command::new(python);
    command
        .arg("-I")
        .arg(fixture_dir().join("gen_avm.py"))
        .args(args);
    command
}

fn assemble(python: &Path, out_dir: &Path) {
    checked(&mut generator(
        python,
        &[
            "assemble".as_ref(),
            "--out-dir".as_ref(),
            out_dir.as_os_str(),
        ],
    ));
}

fn write_truth(python: &Path, map: &Path, out: &Path) -> Output {
    let source = fixture_dir().join("avm_r.c");
    run(&mut generator(
        python,
        &[
            "truth".as_ref(),
            "--map".as_ref(),
            map.as_os_str(),
            "--source".as_ref(),
            source.as_os_str(),
            "--out".as_ref(),
            out.as_os_str(),
        ],
    ))
}

fn read_truth(path: &Path) -> TruthDocument {
    let text = fs::read_to_string(path).unwrap();
    serde_json::from_str(&text).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

/// `#define NAME VALUE` lines of the generated ISA include.
fn isa_defines(text: &str) -> BTreeMap<String, u64> {
    text.lines()
        .filter_map(|line| line.strip_prefix("#define "))
        .map(|rest| {
            let (name, value) = rest.split_once(' ').unwrap();
            let value = value.trim().trim_end_matches('u');
            let parsed = match value.strip_prefix("0x") {
                Some(hex) => u64::from_str_radix(hex, 16),
                None => value.parse(),
            };
            (name.to_owned(), parsed.unwrap())
        })
        .collect()
}

/// The byte values of the generated code include (comments ignored).
fn code_bytes(text: &str) -> Vec<u8> {
    text.lines()
        .map(|line| line.split("/*").next().unwrap())
        .flat_map(|line| line.split(','))
        .map(str::trim)
        .filter(|token| !token.is_empty())
        .map(|token| u8::from_str_radix(token.strip_prefix("0x").unwrap(), 16).unwrap())
        .collect()
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn hex_bytes(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "odd hex {text:?}");
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

// ---------------------------------------------------------------------------
// Truth checks that need no image.

fn opcode_names(vm: &VmTruth) -> BTreeMap<u8, String> {
    vm.opcode_map
        .iter()
        .map(|entry| (entry.opcode, entry.mnemonic.clone()))
        .collect()
}

/// The successors a record has under the rung 1a ISA.
fn expected_edges(record: &ListingEntry) -> Vec<(EdgeKind, u32)> {
    let target = || {
        let operand = record.operands.last().unwrap();
        assert_eq!(operand.kind, OperandKind::Target, "{}", record.text);
        operand.value * RECORD_BYTES as u32
    };
    let next = record.offset + record.length;
    match record.mnemonic.as_str() {
        "halt" => vec![],
        "jmp" => vec![(EdgeKind::Jump, target())],
        "jnz" | "jltu" => vec![(EdgeKind::Taken, target()), (EdgeKind::Fallthrough, next)],
        _ => vec![(EdgeKind::Fallthrough, next)],
    }
}

/// The operand form of each rung 1a mnemonic: `r` a register field, `i8` and
/// `i16` an immediate, `t8` and `t16` a record index.
fn isa_form(mnemonic: &str) -> Option<&'static str> {
    Some(match mnemonic {
        "halt" => "r",
        "mov" | "shr" => "rr",
        "add" | "and" | "mul" | "or" | "sub" | "xor" => "rrr",
        "addi" => "rri8",
        "ldi" => "ri16",
        "jnz" => "rt16",
        "jltu" => "rrt8",
        "jmp" => "t16",
        _ => return None,
    })
}

/// The operands a 4-byte record `[opcode, a, b, c]` holds in `form`. A
/// 16-bit field is `b | c << 8`; the unused `a` of `t16` must be zero.
fn decode_operands(form: &str, record: &[u8]) -> Vec<ListingOperand> {
    let [_, a, b, c] = [record[0], record[1], record[2], record[3]].map(u32::from);
    let wide = b | c << 8;
    let operand = |kind, value| ListingOperand { kind, value };
    let (reg, imm, target) = (OperandKind::Reg, OperandKind::Imm, OperandKind::Target);
    match form {
        "r" => vec![operand(reg, a)],
        "rr" => vec![operand(reg, a), operand(reg, b)],
        "rrr" => vec![operand(reg, a), operand(reg, b), operand(reg, c)],
        "rri8" => vec![operand(reg, a), operand(reg, b), operand(imm, c)],
        "ri16" => vec![operand(reg, a), operand(imm, wide)],
        "rt16" => vec![operand(reg, a), operand(target, wide)],
        "rrt8" => vec![operand(reg, a), operand(reg, b), operand(target, c)],
        "t16" => {
            assert_eq!(a, 0, "t16 leaves field a zero");
            vec![operand(target, wide)]
        }
        other => panic!("unknown operand form {other:?}"),
    }
}

/// Checks the truth for internal consistency and against the rung 1a ISA,
/// and returns the program bytes the listing describes.
fn check_truth_shape(truth: &TruthDocument) -> Vec<u8> {
    assert_eq!(truth.format, "aletheia.truth");
    assert_eq!(truth.version, 1);
    assert_eq!(truth.variant, "avm_r@msvc-x64-o2");
    assert_eq!(truth.source, "generator");
    let vm = &truth.vm;
    assert_eq!(vm.rung, "1a");
    assert_eq!(vm.form, "central_switch");
    assert_eq!(vm.confidence, "exact");

    assert_eq!(vm.entry.symbol, INTERPRETER);
    assert_eq!(vm.entry.va, vm.image_base + u64::from(vm.entry.rva));
    assert_eq!(vm.dispatcher.function, INTERPRETER);
    assert_eq!(
        (vm.dispatcher.rva, vm.dispatcher.va),
        (vm.entry.rva, vm.entry.va)
    );
    assert_eq!(vm.dispatcher.site, None);
    assert_eq!(vm.dispatcher.confidence, "approximate");

    assert_eq!(
        (
            vm.roles.vip.name.as_str(),
            vm.roles.vip.unit.as_str(),
            vm.roles.vip.record_bytes
        ),
        ("vip", "record", RECORD_BYTES as u32)
    );
    assert!(vm.roles.vsp.is_none(), "a register VM has no VSP");
    assert_eq!(
        (
            vm.roles.context.name.as_str(),
            vm.roles.context.slots,
            vm.roles.context.slot_bytes
        ),
        ("reg", 8, 4)
    );
    assert!(vm.roles.keys.is_empty(), "rung 1a has no operand keys");

    // Opcode map: every mnemonic once, distinct opcodes, one handler each.
    let mnemonics: BTreeSet<_> = vm.opcode_map.iter().map(|e| e.mnemonic.as_str()).collect();
    assert_eq!(mnemonics, MNEMONICS.into_iter().collect());
    let opcodes = opcode_names(vm);
    assert_eq!(opcodes.len(), vm.opcode_map.len(), "duplicate opcode");
    assert_ne!(
        opcodes.values().map(String::as_str).collect::<Vec<_>>(),
        MNEMONICS,
        "opcode values must not follow the mnemonic order"
    );
    let handlers: BTreeMap<_, _> = vm.handlers.iter().map(|h| (h.label.as_str(), h)).collect();
    assert_eq!(handlers.len(), vm.handlers.len(), "duplicate handler label");
    let mut claimed = BTreeSet::new();
    for handler in &vm.handlers {
        assert_eq!(handler.source, "map", "{}", handler.label);
        assert_eq!(handler.va, vm.image_base + u64::from(handler.rva));
        for &opcode in &handler.opcodes {
            assert!(
                claimed.insert(opcode),
                "opcode {opcode:#x} has two handlers"
            );
        }
    }
    for entry in &vm.opcode_map {
        assert_eq!(entry.handler, format!("avm_r_h_{}", entry.mnemonic));
        let handler = handlers[entry.handler.as_str()];
        assert_eq!(handler.opcodes, [entry.opcode], "{}", entry.mnemonic);
        assert_eq!(handler.class, entry.class, "{}", entry.mnemonic);
        assert_eq!(
            Some(entry.form.as_str()),
            isa_form(&entry.mnemonic),
            "operand form of {}",
            entry.mnemonic
        );
    }
    assert_eq!(claimed, opcodes.keys().copied().collect());

    // Listing: contiguous 4-byte records whose bytes agree with the decoded
    // fields and the opcode map.
    assert!(!vm.listing.is_empty());
    let mut code = Vec::new();
    for (index, record) in vm.listing.iter().enumerate() {
        assert_eq!(record.index as usize, index);
        assert_eq!(record.offset as usize, index * RECORD_BYTES);
        assert_eq!(record.length as usize, RECORD_BYTES);
        let bytes = hex_bytes(&record.bytes);
        assert_eq!(bytes.len(), RECORD_BYTES, "{}", record.text);
        assert_eq!(bytes[0], record.opcode, "{}", record.text);
        assert_eq!(opcodes.get(&record.opcode), Some(&record.mnemonic));
        let entry = vm
            .opcode_map
            .iter()
            .find(|entry| entry.opcode == record.opcode)
            .unwrap();
        assert_eq!(record.class, entry.class, "{}", record.text);
        assert!(record.text.starts_with(&record.mnemonic), "{}", record.text);
        let registers: Vec<_> = record
            .operands
            .iter()
            .filter(|operand| operand.kind == OperandKind::Reg)
            .map(|operand| operand.value)
            .collect();
        assert!(registers.iter().all(|&register| register < 8));
        let fields = [bytes[1], bytes[2], bytes[3]].map(u32::from);
        assert_eq!(
            registers,
            fields[..registers.len()],
            "register operands come first, in field order: {}",
            record.text
        );
        assert_eq!(
            record.operands,
            decode_operands(&entry.form, &bytes),
            "operands of {} as its {} form decodes them",
            record.text,
            entry.form
        );
        for operand in &record.operands {
            if operand.kind == OperandKind::Target {
                assert!(
                    (operand.value as usize) < vm.listing.len(),
                    "{}",
                    record.text
                );
            }
        }
        code.extend_from_slice(&bytes);
    }
    let bytecode = &vm.bytecode;
    assert_eq!(bytecode.symbol, BYTECODE);
    assert_eq!(bytecode.va, vm.image_base + u64::from(bytecode.rva));
    assert_eq!(bytecode.size as usize, code.len());
    assert_eq!(bytecode.records as usize, vm.listing.len());
    assert_eq!(bytecode.record_bytes as usize, RECORD_BYTES);
    assert_eq!(bytecode.sha256, sha256_hex(&code));

    // Virtual CFG: blocks partition the program, and the edges are exactly
    // the successors of each block's last record.
    let cfg = &vm.vcfg;
    assert_eq!(cfg.entry, 0);
    let mut next_start = 0;
    let mut expected = Vec::new();
    let starts: BTreeSet<_> = cfg.blocks.iter().map(|block| block.start).collect();
    for block in &cfg.blocks {
        assert_eq!(block.start, next_start, "blocks must be contiguous");
        assert!(block.end > block.start);
        assert_eq!(
            block.records as usize * RECORD_BYTES,
            (block.end - block.start) as usize
        );
        next_start = block.end;
        let last = &vm.listing[block.end as usize / RECORD_BYTES - 1];
        assert_eq!(block.exit, last.mnemonic == "halt", "block {}", block.start);
        for (kind, to) in expected_edges(last) {
            assert!(
                starts.contains(&to),
                "edge into the middle of a block: {to}"
            );
            expected.push(VirtualEdge {
                from: block.start,
                to,
                kind,
            });
        }
        // Only the last record of a block may transfer control.
        for record in
            &vm.listing[block.start as usize / RECORD_BYTES..block.end as usize / RECORD_BYTES - 1]
        {
            let next = record.offset + record.length;
            assert_eq!(
                expected_edges(record),
                [(EdgeKind::Fallthrough, next)],
                "{} ends a block early",
                record.text
            );
        }
    }
    assert_eq!(next_start as usize, code.len());
    // The partition is the minimal one: a block starts exactly at the entry,
    // at a record some record transfers to, or after a record that does not
    // simply fall through. An extra leader would split a block for nothing.
    let mut leaders = BTreeSet::from([cfg.entry]);
    for record in &vm.listing {
        let next = record.offset + record.length;
        let edges = expected_edges(record);
        if edges != [(EdgeKind::Fallthrough, next)] {
            leaders.extend(edges.iter().map(|&(_, to)| to));
            if (next as usize) < code.len() {
                leaders.insert(next);
            }
        }
    }
    assert_eq!(starts, leaders, "vCFG block starts are not the leaders");
    let mut actual = cfg.edges.clone();
    actual.sort();
    expected.sort();
    assert_eq!(actual, expected);
    // Every jump target starts a block.
    for record in &vm.listing {
        for (_, to) in expected_edges(record) {
            if record.mnemonic.starts_with('j') {
                assert!(starts.contains(&to), "{} targets mid-block", record.text);
            }
        }
    }

    let source = &vm.source_function;
    assert_eq!(source.file, "tests/fixtures/devirt/avm_r.c");
    assert_eq!(
        source.sha256,
        sha256_hex(&fs::read(fixture_dir().join("avm_r.c")).unwrap())
    );
    assert_eq!(source.interpreter, vm.entry);
    assert_eq!(source.plain_twin.symbol, PLAIN_TWIN);
    assert_eq!(
        source.plain_twin.va,
        vm.image_base + u64::from(source.plain_twin.rva)
    );
    assert_eq!(source.inputs, ["x", "y"]);
    assert_eq!(source.fault, u32::MAX);
    assert!(source.max_steps > 0);
    code
}

// ---------------------------------------------------------------------------
// Generator tests (Python only).

/// A link `/MAP` file in MSVC's layout with the rung 1a symbols at fixed
/// addresses, and those addresses as RVAs. `skip` leaves one symbol out;
/// `bytecode_class` names the class of the group that holds the bytecode.
fn synthetic_map(skip: Option<&str>, bytecode_class: &str) -> (String, BTreeMap<String, u64>) {
    const BASE: u64 = 0x1_8000_0000;
    let mut symbols = BTreeMap::new();
    for (index, mnemonic) in MNEMONICS.iter().enumerate() {
        symbols.insert(format!("avm_r_h_{mnemonic}"), 0x1000 + 0x20 * index as u64);
    }
    symbols.insert(PLAIN_TWIN.to_owned(), 0x1400);
    symbols.insert(INTERPRETER.to_owned(), 0x1500);
    let mut map = format!(
        " avm_r\n\n Timestamp is 00000000 (synthetic)\n\n Preferred load address is {BASE:016x}\n\n \
         Start         Length     Name                   Class\n \
         0001:00000000 00001000H .text$mn                CODE\n \
         0002:00000000 00000100H .rdata                  {bytecode_class}\n\n  \
         Address         Publics by Value              Rva+Base               Lib:Object\n\n \
         0000:00000000       __ImageBase                {BASE:016x}     <linker-defined>\n"
    );
    for (name, rva) in &symbols {
        if Some(name.as_str()) == skip {
            continue;
        }
        map.push_str(&format!(
            " 0001:{:08x}       {name:<26} {:016x} f   avm_r.obj\n",
            rva - 0x1000,
            BASE + rva
        ));
    }
    if skip != Some(BYTECODE) {
        map.push_str(&format!(
            " 0002:00000000       {BYTECODE:<26} {:016x}     avm_r.obj\n",
            BASE + 0x2000
        ));
    }
    map.push_str("\n entry point at        0000:00000000\n\n Static symbols\n\n");
    symbols.insert(BYTECODE.to_owned(), 0x2000);
    (map, symbols)
}

#[test]
fn generator_program_computes_the_plain_twin() {
    let Some(python) = python() else {
        return;
    };
    let scratch = msvc::new_scratch();
    assemble(&python, &scratch);
    let defines = isa_defines(&fs::read_to_string(scratch.join("avm_r_isa.inc")).unwrap());
    let code = code_bytes(&fs::read_to_string(scratch.join("avm_r_code.inc")).unwrap());
    assert_eq!(defines["AVM_R_RECORD_BYTES"], RECORD_BYTES as u64);
    assert_eq!(defines["AVM_R_REGISTERS"], 8);
    assert_eq!(defines["AVM_R_REGISTER_MASK"], 7);
    assert_eq!(defines["AVM_R_SHR_AMOUNT"], u64::from(SHR_AMOUNT));
    assert_eq!(defines["AVM_R_FAULT"], u64::from(u32::MAX));
    assert_eq!(defines["AVM_R_CODE_BYTES"], code.len() as u64);
    assert_eq!(defines["AVM_R_RECORDS"] as usize * RECORD_BYTES, code.len());
    let opcodes: BTreeMap<u8, String> = MNEMONICS
        .iter()
        .map(|mnemonic| {
            let value = defines[&format!("AVM_R_OP_{}", mnemonic.to_uppercase())];
            (u8::try_from(value).unwrap(), (*mnemonic).to_owned())
        })
        .collect();
    assert_eq!(opcodes.len(), MNEMONICS.len(), "opcode values must differ");
    let max_steps = u32::try_from(defines["AVM_R_MAX_STEPS"]).unwrap();
    for (x, y) in inputs() {
        assert_eq!(
            run_bytecode(&code, &opcodes, x, y, max_steps),
            Ok(plain_reference(x, y)),
            "({x:#x}, {y:#x})"
        );
    }

    // The truth, written from a synthetic map, matches the includes and
    // resolves every symbol to the map's address.
    let (map, symbols) = synthetic_map(None, "DATA");
    fs::write(scratch.join("avm_r.map"), map).unwrap();
    let output = write_truth(
        &python,
        &scratch.join("avm_r.map"),
        &scratch.join("avm_r.truth.json"),
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let truth = read_truth(&scratch.join("avm_r.truth.json"));
    assert_eq!(check_truth_shape(&truth), code);
    assert_eq!(opcode_names(&truth.vm), opcodes);
    let vm = &truth.vm;
    assert_eq!(vm.image_base, 0x1_8000_0000);
    assert_eq!(u64::from(vm.entry.rva), symbols[INTERPRETER]);
    assert_eq!(
        u64::from(vm.source_function.plain_twin.rva),
        symbols[PLAIN_TWIN]
    );
    assert_eq!(u64::from(vm.bytecode.rva), symbols[BYTECODE]);
    for handler in &vm.handlers {
        assert_eq!(u64::from(handler.rva), symbols[&handler.label]);
    }
}

#[test]
fn generator_refuses_maps_that_do_not_resolve_the_vm() {
    let Some(python) = python() else {
        return;
    };
    let scratch = msvc::new_scratch();
    let cases = [
        (synthetic_map(Some("avm_r_h_jmp"), "DATA").0, "avm_r_h_jmp"),
        (synthetic_map(Some(INTERPRETER), "DATA").0, INTERPRETER),
        (synthetic_map(None, "CODE").0, "expected DATA"),
        (
            String::from(" avm_r\n\n no addresses here\n"),
            "load address",
        ),
        (
            synthetic_map(None, "DATA").0.replace(
                " Preferred load address",
                " Preferred load address is 0000000140000000\n Preferred load address",
            ),
            "two preferred load addresses",
        ),
    ];
    for (number, (map, expected)) in cases.into_iter().enumerate() {
        let map_path = scratch.join(format!("bad{number}.map"));
        let out = scratch.join(format!("bad{number}.truth.json"));
        fs::write(&map_path, map).unwrap();
        let output = write_truth(&python, &map_path, &out);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "case {number}: {stderr}");
        assert!(
            stderr.starts_with("gen_avm.py: error: ") && stderr.contains(expected),
            "case {number}: {stderr}"
        );
        assert!(!stderr.contains("Traceback"), "case {number}: {stderr}");
        assert!(!out.exists(), "case {number} wrote a truth file");
    }
}

// ---------------------------------------------------------------------------
// The MSVC rung.

/// Compiles `avm_r.c` at `/O2` with the generated includes in `out_dir` and
/// links `avm_r.dll` and `avm_r.map` there under the Tier A rules, returning
/// the DLL. `None` when `link.exe` is not beside `cl`.
fn build_rung_1a(cl: &Path, out_dir: &Path) -> Option<PathBuf> {
    let link = cl.with_file_name("link.exe");
    if !link.is_file() {
        return None;
    }
    let source = fixture_dir().join("avm_r.c");
    checked(
        Command::new(cl)
            .current_dir(out_dir)
            .env_remove("CL")
            .env_remove("_CL_")
            .args(["/nologo", "/c", "/O2", "/GS-", "/Zl", "/W4", "/WX"])
            .arg(format!("/I{}", out_dir.display()))
            .arg("/Foavm_r.obj")
            .arg(&source),
    );
    checked(
        Command::new(link)
            .current_dir(out_dir)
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
                "/MAP:avm_r.map",
                "/OUT:avm_r.dll",
                "avm_r.obj",
            ]),
    );
    Some(out_dir.join("avm_r.dll"))
}

/// Calls both exports of the DLL at `dll` on `pairs` through ctypes, after
/// checking the file's SHA-256 inside the child, and returns
/// `(interpreted, plain)`.
fn call_exports(
    python: &Path,
    dll: &Path,
    sha256: &str,
    pairs: &[(u32, u32)],
) -> (Vec<u32>, Vec<u32>) {
    const CALL: &str = r#"
import ctypes, hashlib, json, sys
path, digest, pairs = sys.argv[1], sys.argv[2], json.loads(sys.argv[3])
with open(path, "rb") as handle:
    if hashlib.sha256(handle.read()).hexdigest() != digest:
        sys.exit("fixture hash changed before loading")
fixture = ctypes.WinDLL(path)
results = []
for name in ("avm_r_run", "avm_r_plain"):
    function = getattr(fixture, name)
    function.argtypes = (ctypes.c_uint32, ctypes.c_uint32)
    function.restype = ctypes.c_uint32
    results.append([function(x, y) for x, y in pairs])
print(json.dumps(results))
"#;
    let output = checked(
        Command::new(python)
            .args(["-I", "-c", CALL])
            .arg(dll)
            .arg(sha256)
            .arg(serde_json::to_string(pairs).unwrap()),
    );
    let [interpreted, plain]: [Vec<u32>; 2] = serde_json::from_slice(&output.stdout).unwrap();
    (interpreted, plain)
}

fn unknown_operations(function: &Function) -> Vec<String> {
    function
        .instructions
        .iter()
        .filter(|instruction| matches!(instruction.operation, Operation::Unknown { .. }))
        .map(|instruction| format!("{:#x}: {:?}", instruction.source.va, instruction.operation))
        .collect()
}

fn lift_clean(snapshot: &AnalysisSnapshot, name: &str, va: u64) -> Function {
    let function = snapshot
        .lift_ir(va, LIFT_BUDGET)
        .unwrap_or_else(|error| panic!("{name} at {va:#x}: {error}"));
    assert!(!function.instructions.is_empty(), "{name}");
    let unknown = unknown_operations(&function);
    assert!(
        unknown.is_empty(),
        "{name} lifts with Unknown operations (change the C source, not the lifter): {unknown:#?}"
    );
    function
}

fn direct_calls(function: &Function) -> BTreeSet<u64> {
    function
        .instructions
        .iter()
        .filter_map(|instruction| match &instruction.operation {
            Operation::Call {
                target: Target::Direct { va },
                ..
            } => Some(*va),
            _ => None,
        })
        .collect()
}

/// `len` file-backed bytes at `rva`.
fn image_bytes<'a>(snapshot: &AnalysisSnapshot, raw: &'a [u8], rva: u32, len: usize) -> &'a [u8] {
    let section = snapshot
        .pe
        .sections
        .iter()
        .find(|section| section.contains_rva(rva))
        .unwrap_or_else(|| panic!("{rva:#x} is in no section"));
    let within = (rva - section.vaddr) as usize;
    assert!(
        within + len <= section.raw_size as usize,
        "{rva:#x}+{len} is not file-backed"
    );
    let start = section.raw_ptr as usize + within;
    &raw[start..start + len]
}

/// Instructions decoded from the interpreter entry while looking for the
/// switch dispatch.
const MAX_DISPATCH_SCAN: usize = 256;

/// The jump table RVA and the `cases` case-block VAs of the interpreter's
/// central switch, read from its jump table in the image. MSVC x64 `/O2`
/// emits `lea B, [image base]` (RIP-relative), `mov r32 T, [B + index*4 +
/// table_rva]`, `add T, B`, and `jmp T`; this decodes forward from
/// `entry_rva` to that `jmp` and panics if the shape differs, naming what it
/// found.
fn switch_case_vas(
    snapshot: &AnalysisSnapshot,
    raw: &[u8],
    entry_rva: u32,
    cases: usize,
) -> (u32, Vec<u64>) {
    let base = snapshot.pe.image_base;
    let text = snapshot
        .pe
        .sections
        .iter()
        .find(|section| section.contains_rva(entry_rva))
        .unwrap();
    let available = (text.vaddr + text.raw_size.min(text.vsize) - entry_rva) as usize;
    let code = image_bytes(snapshot, raw, entry_rva, available);
    let mut decoder = Decoder::with_ip(64, code, base + u64::from(entry_rva), DecoderOptions::NONE);
    let mut image_base_registers = BTreeSet::new();
    let mut table = None;
    for _ in 0..MAX_DISPATCH_SCAN {
        if !decoder.can_decode() {
            break;
        }
        let instruction = decoder.decode();
        assert!(
            !instruction.is_invalid(),
            "undecodable byte at {:#x}",
            instruction.ip()
        );
        match instruction.mnemonic() {
            Mnemonic::Lea
                if instruction.is_ip_rel_memory_operand()
                    && instruction.ip_rel_memory_address() == base =>
            {
                image_base_registers.insert(instruction.op0_register().full_register());
            }
            Mnemonic::Mov
                if instruction.op1_kind() == OpKind::Memory
                    && instruction.memory_index() != Register::None
                    && instruction.memory_index_scale() == 4
                    && image_base_registers.contains(&instruction.memory_base()) =>
            {
                table = Some((
                    instruction.op0_register().full_register(),
                    instruction.memory_displacement64(),
                ));
            }
            Mnemonic::Jmp if instruction.op0_kind() == OpKind::Register => {
                let (register, displacement) = table.unwrap_or_else(|| {
                    panic!(
                        "jmp {:?} at {:#x} has no image-base table load before it",
                        instruction.op0_register(),
                        instruction.ip()
                    )
                });
                assert_eq!(instruction.op0_register(), register);
                let table_rva = u32::try_from(displacement).unwrap();
                let cases = image_bytes(snapshot, raw, table_rva, cases * 4)
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|entry| base + u64::from(u32::from_le_bytes(*entry)))
                    .collect();
                return (table_rva, cases);
            }
            _ => {}
        }
    }
    panic!("no central switch dispatch in the first {MAX_DISPATCH_SCAN} instructions");
}

/// The `[begin, end)` RVAs of the one x64 exception-directory record that
/// starts at `entry_rva`, read from the image's data directory 3.
fn pdata_range(snapshot: &AnalysisSnapshot, raw: &[u8], entry_rva: u32) -> (u32, u32) {
    let u32_at = |offset: usize| u32::from_le_bytes(raw[offset..offset + 4].try_into().unwrap());
    let optional = u32_at(0x3c) as usize + 24;
    assert_eq!(
        u16::from_le_bytes([raw[optional], raw[optional + 1]]),
        0x20b,
        "PE32+"
    );
    let directory = optional + 112 + 3 * 8;
    let (rva, size) = (u32_at(directory), u32_at(directory + 4) as usize);
    assert!(
        size > 0 && size.is_multiple_of(12),
        "exception directory size {size}"
    );
    let records: Vec<(u32, u32)> = image_bytes(snapshot, raw, rva, size)
        .as_chunks::<12>()
        .0
        .iter()
        .map(|record| {
            let field = |at: usize| u32::from_le_bytes(record[at..at + 4].try_into().unwrap());
            (field(0), field(4))
        })
        .filter(|&(begin, _)| begin == entry_rva)
        .collect();
    assert_eq!(
        records.len(),
        1,
        "exception records starting at {entry_rva:#x}: {records:x?}"
    );
    records[0]
}

/// Every instruction a linear sweep decodes in `[begin, end)`, split into
/// body instructions and `nop`/`int3` padding.
fn linear_sweep(
    snapshot: &AnalysisSnapshot,
    raw: &[u8],
    begin: u32,
    end: u32,
) -> (BTreeSet<u64>, BTreeSet<u64>) {
    let code = image_bytes(snapshot, raw, begin, (end - begin) as usize);
    let base = snapshot.pe.image_base;
    let mut decoder = Decoder::with_ip(64, code, base + u64::from(begin), DecoderOptions::NONE);
    let (mut body, mut padding) = (BTreeSet::new(), BTreeSet::new());
    while decoder.can_decode() {
        let instruction = decoder.decode();
        assert!(
            !instruction.is_invalid(),
            "undecodable byte at {:#x} in the linear sweep",
            instruction.ip()
        );
        if matches!(instruction.mnemonic(), Mnemonic::Nop | Mnemonic::Int3) {
            padding.insert(instruction.ip());
        } else {
            body.insert(instruction.ip());
        }
    }
    (body, padding)
}

#[test]
#[ignore = "requires the MSVC x64 C compiler and Windows Python"]
fn rung_1a_interpreter_matches_plain_twin_and_lifts_without_unknown() {
    let Some(cl) = corpus::require_found(msvc::MSVC_X64_CL, msvc::msvc_x64_cl()) else {
        return;
    };
    let Some(python) = python() else {
        return;
    };
    let scratch = msvc::new_scratch();
    assemble(&python, &scratch);
    let Some(dll) = corpus::require_found(msvc::MSVC_X64_LINK, build_rung_1a(&cl, &scratch)) else {
        return;
    };
    let map = scratch.join("avm_r.map");
    assert!(map.is_file(), "link wrote no /MAP file");
    let truth_path = scratch.join("avm_r.truth.json");
    let output = write_truth(&python, &map, &truth_path);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let truth = read_truth(&truth_path);
    let code = check_truth_shape(&truth);
    let vm = &truth.vm;

    // Tier A, checked before anything loads the DLL.
    let raw = fs::read(&dll).unwrap();
    let digest = sha256_hex(&raw);
    let snapshot = AnalysisSnapshot::from_bytes(raw.clone());
    assert!(snapshot.pe.ok, "{:?}", snapshot.pe.error);
    assert!(snapshot.pe.is_dll);
    assert_eq!(snapshot.pe.machine, 0x8664);
    assert_eq!(snapshot.pe.entry_rva, 0, "Tier A DLLs are /NOENTRY");
    assert!(
        snapshot.pe.import_dlls.is_empty() && snapshot.pe.import_func_count == 0,
        "rung 1a links no runtime: {:?}",
        snapshot.pe.import_dlls
    );
    let metadata = snapshot.pe_metadata(Cancellation::NEVER).unwrap();
    assert!(metadata.tls.is_none(), "Tier A DLLs have no TLS");
    assert!(metadata.delay_imports.is_empty());

    // The truth agrees with the image: base, exports, sections, bytes.
    assert_eq!(vm.image_base, snapshot.pe.image_base);
    let exports: BTreeMap<_, _> = metadata
        .exports
        .as_ref()
        .expect("rung 1a exports")
        .entries
        .iter()
        .flat_map(|export| {
            export
                .names
                .iter()
                .map(move |name| (name.text.as_str(), export.target_rva))
        })
        .collect();
    assert_eq!(
        exports.keys().copied().collect::<Vec<_>>(),
        [PLAIN_TWIN, INTERPRETER]
    );
    assert_eq!(exports[INTERPRETER], vm.entry.rva);
    assert_eq!(exports[PLAIN_TWIN], vm.source_function.plain_twin.rva);
    let section = |rva: u32| {
        snapshot
            .pe
            .sections
            .iter()
            .find(|section| section.contains_rva(rva))
            .unwrap_or_else(|| panic!("{rva:#x} is in no section"))
    };
    let text = section(vm.entry.rva);
    assert_eq!(text.name, ".text");
    assert!(text.executable);
    for handler in &vm.handlers {
        let found = section(handler.rva);
        assert!(
            found.name == ".text" && found.executable && handler.rva < text.vaddr + text.vsize,
            "{} at {:#x} is outside the mapped .text",
            handler.label,
            handler.rva
        );
    }
    let data = section(vm.bytecode.rva);
    assert!(
        data.readable && !data.executable && !data.writable,
        "{}",
        data.name
    );
    let offset = (vm.bytecode.rva - data.vaddr + data.raw_ptr) as usize;
    assert!(vm.bytecode.rva - data.vaddr + vm.bytecode.size <= data.raw_size);
    let image_code = &raw[offset..offset + code.len()];
    assert_eq!(
        image_code,
        code.as_slice(),
        "image bytecode differs from the listing"
    );

    // Lifting: the interpreter, every switch case, every handler, and the
    // plain twin stay inside the current lifter subset.
    let interpreter = lift_clean(&snapshot, INTERPRETER, vm.entry.va);
    let handler_vas: BTreeSet<_> = vm.handlers.iter().map(|handler| handler.va).collect();
    let mut covered: BTreeSet<_> = interpreter
        .instructions
        .iter()
        .map(|instruction| instruction.source.va)
        .collect();
    let called = direct_calls(&interpreter);
    assert!(
        called.is_subset(&handler_vas),
        "unexpected callee in {called:#x?}"
    );
    // `lift_ir` stops at the switch's indirect jump when no jump table is
    // recovered, so each case is lifted from its table entry. Case k is
    // opcode `first + k`, and it must call exactly the truth's handler.
    let opcodes: Vec<u8> = vm.opcode_map.iter().map(|entry| entry.opcode).collect();
    let first = *opcodes.iter().min().unwrap();
    let mut sorted = opcodes.clone();
    sorted.sort_unstable();
    assert!(
        sorted
            .iter()
            .enumerate()
            .all(|(k, &opcode)| usize::from(opcode - first) == k),
        "rung 1a opcodes must be dense: {sorted:#x?}"
    );
    let (table_rva, cases) = switch_case_vas(&snapshot, &raw, vm.entry.rva, opcodes.len());
    for (k, &case) in cases.iter().enumerate() {
        let opcode = first + k as u8;
        let handler = vm
            .handlers
            .iter()
            .find(|handler| handler.opcodes.contains(&opcode))
            .unwrap();
        let rva = u32::try_from(case - vm.image_base).unwrap();
        assert!(
            text.contains_rva(rva),
            "case {opcode:#x} at {case:#x} is outside .text"
        );
        let lifted = lift_clean(&snapshot, &format!("case {opcode:#x}"), case);
        assert_eq!(
            direct_calls(&lifted),
            BTreeSet::from([handler.va]),
            "case {opcode:#x} must call {}",
            handler.label
        );
        covered.extend(
            lifted
                .instructions
                .iter()
                .map(|instruction| instruction.source.va),
        );
    }
    // The export and case lifts together cover the whole interpreter: every
    // instruction a linear sweep of its exception-directory range decodes,
    // up to the jump table if MSVC placed it inside the range, apart from
    // padding, and nothing outside that range.
    let (begin, end) = pdata_range(&snapshot, &raw, vm.entry.rva);
    let sweep_end = if (begin..end).contains(&table_rva) {
        table_rva
    } else {
        end
    };
    let (body, padding) = linear_sweep(&snapshot, &raw, begin, sweep_end);
    let missing: Vec<_> = body.difference(&covered).collect();
    let outside: Vec<_> = covered
        .iter()
        .filter(|va| !body.contains(va) && !padding.contains(va))
        .collect();
    assert!(
        missing.is_empty() && outside.is_empty(),
        "{INTERPRETER} [{begin:#x}, {end:#x}), table at {table_rva:#x}: {} instructions, \
         {} lifted; not lifted {missing:#x?}; lifted outside the function {outside:#x?}",
        body.len(),
        covered.len()
    );
    let mut handler_instructions = 0;
    for handler in &vm.handlers {
        handler_instructions += lift_clean(&snapshot, &handler.label, handler.va)
            .instructions
            .len();
    }
    let plain = lift_clean(&snapshot, PLAIN_TWIN, vm.source_function.plain_twin.va);
    println!(
        "rung 1a: lift_ir from the export reaches {} interpreter instructions and recovers {} \
         jump table(s); with the {} switch cases, {} distinct interpreter instructions lift \
         with no Unknown, covering all {} instructions of its range [{begin:#x}, {end:#x}) \
         ({} padding); {} handler instructions; plain twin {}",
        interpreter.instructions.len(),
        interpreter.jump_tables.len(),
        cases.len(),
        covered.len(),
        body.len(),
        padding.len(),
        handler_instructions,
        plain.instructions.len()
    );

    // Behavior: the interpreted export, the plain export, the Rust reference,
    // and the image's own bytecode run through the truth's opcode map agree.
    let pairs = inputs();
    assert_eq!(pairs.len(), INPUTS);
    let (interpreted, plain_results) = call_exports(&python, &dll, &digest, &pairs);
    assert_eq!(interpreted.len(), INPUTS);
    assert_eq!(plain_results.len(), INPUTS);
    let opcodes = opcode_names(vm);
    for (index, &(x, y)) in pairs.iter().enumerate() {
        let expected = plain_reference(x, y);
        assert_eq!(
            plain_results[index], expected,
            "plain twin, input {index} ({x:#x}, {y:#x})"
        );
        assert_eq!(
            interpreted[index], expected,
            "interpreter, input {index} ({x:#x}, {y:#x})"
        );
        assert_eq!(
            run_bytecode(image_code, &opcodes, x, y, vm.source_function.max_steps),
            Ok(expected),
            "image bytecode, input {index}"
        );
    }
    println!("rung 1a: {INPUTS} inputs agree (interpreted, plain, reference, image bytecode)");
}
