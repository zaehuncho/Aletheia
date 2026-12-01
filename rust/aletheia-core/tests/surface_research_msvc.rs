//! Benign fixtures and manifests for the attack-surface track's
//! vulnerability-research milestones (suite plan T20-P6): crash triage
//! (T20-M21, M28), fuzzing (M22), hardening (M23), advisories (M24), and
//! gadgets (M25).
//!
//! The files under `tests/fixtures/surface/` are `crash_oob.c`, `harden.c`,
//! `fuzz_target.c`, `driver_bug.c` (a variant of T20-P5's `driver.c` that
//! includes P5's `kernel_min.h` and links against an import library from
//! P5's `ntoskrnl_subset.def`), `advisories_fixture.jsonl`, and
//! `gadgets.hex`. Their manifests are `expected/{crash,harden,fuzz,gadgets,
//! advisories}.json`; `crash.json` holds `driver_bug.c` under `kernel`.
//! Manifests name functions, never RVAs, except `gadgets.json`, whose
//! offsets are into the hand-assembled section itself.
//!
//! Two kinds of test:
//! - **Always run.** Each manifest is checked against the sources and
//!   against an independent model written here: the hand-assembled crash
//!   functions and every gadget decode (iced-x86) to the listed
//!   instructions; the gadget list is the complete set under the manifest's
//!   rules and each filter subset follows from the decoded instructions; the
//!   register classes and buckets follow section 4.18 of the T20 spec; each
//!   fuzz seed's result and overflow follow the format documented in
//!   `fuzz_target.c`; the hardening statuses follow the section 4.20 table
//!   from each variant's facts; every advisory row is valid, fictitious, and
//!   each component's matches, the request pairs, the OSV conversion, and
//!   the malformed-row rejections follow the stated matching rules; and the
//!   kernel IOCTL codes equal `CTL_CODE` of their macros.
//! - **Ignored, MSVC-gated.** `crash_oob.c` and `fuzz_target.c` are built
//!   as DLLs with `test-support/msvc.rs`'s `build_fixture` (no entry, no
//!   CRT) at `/Od` and `/O2`; `harden.c` with the dynamic CRT once per
//!   variant, and on x86 for SafeSEH when that compiler is present;
//!   `driver_bug.c` with T20-M5's command lines (`cl /kernel /GS- /Zl /Z7`,
//!   `link /DRIVER /SUBSYSTEM:NATIVE /ENTRY:DriverEntry /NODEFAULTLIB
//!   /DEBUG` against `lib /DEF:ntoskrnl_subset.def /MACHINE:X64`; no WDK).
//!   Every manifest name resolves through `pdb_public_symbols`, and an
//!   iced-x86 read checks each fault site, the planted bugs, and the
//!   hardening facts. Each test prints the tool versions it used and prints
//!   `NOT RUN` for each missing tool, and for a `/DRIVER` link that fails,
//!   after printing the linker's output.
//!
//! Nothing built here is loaded, installed, started, or run. The live parts
//! of M22 and M28 (a fuzz campaign over `fuzz_target.c`, loading
//! `driver_bug.c`) belong to those milestones and run only inside a guest
//! behind `ALETHEIA_DYNAMIC_GUEST=1`; this file has no such path.

#[path = "../../test-support/corpus.rs"]
mod corpus;
#[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
#[path = "../../test-support/msvc.rs"]
mod msvc;

use aletheia_core::surface::kernel::layout::{self, DriverSlot};
use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Formatter, Instruction, InstructionInfoFactory,
    IntelFormatter, Mnemonic, OpAccess, OpKind, Register,
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

const MANIFEST_KIND: &str = "aletheia-surface-fixture";
const BUILDS: [&str; 2] = ["/Od", "/O2"];
/// Each manifest stem with the files it covers.
const MANIFESTS: [(&str, &[&str]); 5] = [
    (
        "crash",
        &[
            "crash_oob.c",
            "driver_bug.c",
            "kernel_min.h",
            "ntoskrnl_subset.def",
        ],
    ),
    ("harden", &["harden.c"]),
    ("fuzz", &["fuzz_target.c"]),
    ("gadgets", &["gadgets.hex"]),
    ("advisories", &["advisories_fixture.jsonl"]),
];
/// Lines of a fixture source examined, at most.
const MAX_SOURCE_LINES: usize = 4096;
/// Bytes `gadgets.hex` may hold, at most.
const MAX_HEX_BYTES: usize = 64 * 1024;
/// Rows of an advisory file read, at most (the fixture's own bound; M24's
/// row cap is in the manifest).
const MAX_ADVISORY_ROWS: usize = 1024;
/// Instructions decoded from one function or byte run, at most.
const MAX_DECODED: usize = 4096;
/// Win64 integer argument registers.
const ARGUMENT_REGISTERS: [Register; 4] =
    [Register::RCX, Register::RDX, Register::R8, Register::R9];
/// `CrashHint` names (section 4.18).
const CRASH_HINTS: [&str; 8] = [
    "NullDeref",
    "AddressFromEntryArgument",
    "ReadAv",
    "WriteAv",
    "ExecAv",
    "StackCookieFailFast",
    "HeapCorruptionCode",
    "Other",
];
/// Public NTSTATUS values (ntstatus.h): STATUS_ACCESS_VIOLATION,
/// STATUS_STACK_BUFFER_OVERRUN, STATUS_HEAP_CORRUPTION.
const EXCEPTION_CODES: [(&str, u64); 3] = [
    ("access_violation", 0xC000_0005),
    ("fail_fast", 0xC000_0409),
    ("heap_corruption", 0xC000_0374),
];
/// `EXCEPTION_RECORD.ExceptionInformation[0]` for an access violation.
const ACCESS_CODES: [(&str, u64); 3] = [("read", 0), ("write", 1), ("execute", 8)];
/// Section 4.15's advisory row budget.
const ADVISORY_ROWS_DEFAULT: u64 = 500_000;
const ADVISORY_ROWS_MAXIMUM: u64 = 2_000_000;
/// Section 4.15's gadget budget.
const GADGETS_KEPT_DEFAULT: u64 = 100_000;
const GADGETS_KEPT_MAXIMUM: u64 = 1_000_000;
/// PE header and load-configuration bits (winnt.h) the hardening table uses.
const PE_BITS: [(&str, u64); 11] = [
    ("file_relocs_stripped", 0x0001),
    ("high_entropy_va", 0x0020),
    ("dynamic_base", 0x0040),
    ("force_integrity", 0x0080),
    ("nx_compat", 0x0100),
    ("no_seh", 0x0400),
    ("appcontainer", 0x1000),
    ("guard_cf", 0x4000),
    ("guard_flags_cf_instrumented", 0x0100),
    ("debug_type_ex_dllcharacteristics", 20),
    ("ex_dllcharacteristics_cet_compat", 0x0001),
];

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/surface")
}

fn source_text(name: &str) -> String {
    let path = fixture_dir().join(name);
    fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()))
}

fn manifest(stem: &str) -> Value {
    let path = fixture_dir().join("expected").join(format!("{stem}.json"));
    let text = fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()));
    serde_json::from_str(&text)
        .unwrap_or_else(|error| panic!("{} is not JSON: {error}", path.display()))
}

fn field<'a>(value: &'a Value, key: &str) -> &'a Value {
    value
        .get(key)
        .unwrap_or_else(|| panic!("missing field {key:?} in {value}"))
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    field(value, key)
        .as_str()
        .unwrap_or_else(|| panic!("field {key:?} is not a string in {value}"))
}

fn number(value: &Value, key: &str) -> u64 {
    field(value, key)
        .as_u64()
        .unwrap_or_else(|| panic!("field {key:?} is not an unsigned number in {value}"))
}

fn signed(value: &Value, key: &str) -> i64 {
    field(value, key)
        .as_i64()
        .unwrap_or_else(|| panic!("field {key:?} is not an integer in {value}"))
}

fn flag(value: &Value, key: &str) -> bool {
    field(value, key)
        .as_bool()
        .unwrap_or_else(|| panic!("field {key:?} is not a boolean in {value}"))
}

fn array<'a>(value: &'a Value, key: &str) -> &'a [Value] {
    field(value, key)
        .as_array()
        .unwrap_or_else(|| panic!("field {key:?} is not an array in {value}"))
}

fn strings<'a>(value: &'a Value, key: &str) -> Vec<&'a str> {
    array(value, key)
        .iter()
        .map(|item| {
            item.as_str()
                .unwrap_or_else(|| panic!("{key:?} holds a non-string {item}"))
        })
        .collect()
}

/// A `"0x..."` string field as a number.
fn hex_field(value: &Value, key: &str) -> u64 {
    hex_number(text(value, key))
}

fn hex_number(raw: &str) -> u64 {
    let digits = raw
        .strip_prefix("0x")
        .unwrap_or_else(|| panic!("{raw:?} is not a 0x number"));
    u64::from_str_radix(digits, 16).unwrap_or_else(|error| panic!("{raw:?}: {error}"))
}

/// Bytes from a string of hex digit pairs.
fn hex_bytes(raw: &str) -> Vec<u8> {
    assert!(
        raw.len().is_multiple_of(2) && raw.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "{raw:?} is not hex byte pairs"
    );
    (0..raw.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&raw[index..index + 2], 16).unwrap())
        .collect()
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn assert_sorted_unique(names: &[&str], what: &str) {
    assert!(
        names.windows(2).all(|pair| pair[0] < pair[1]),
        "{what} must be sorted and unique: {names:?}"
    );
}

/// Every string in a JSON value, with its key path.
fn string_leaves(value: &Value, path: &str, out: &mut Vec<(String, String)>) {
    // Manifests are shallow; the depth is bounded by their nesting.
    let mut stack = vec![(path.to_owned(), value)];
    while let Some((path, value)) = stack.pop() {
        match value {
            Value::String(text) => out.push((path, text.clone())),
            Value::Array(items) => {
                for (index, item) in items.iter().enumerate() {
                    stack.push((format!("{path}[{index}]"), item));
                }
            }
            Value::Object(map) => {
                for (key, item) in map {
                    stack.push((format!("{path}.{key}"), item));
                }
            }
            _ => {}
        }
    }
}

// ---- Source parsing -----------------------------------------------------------

/// Source lines with backslash continuations joined, at most
/// [`MAX_SOURCE_LINES`].
fn logical_lines(source: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut pending = String::new();
    for line in source.lines().take(MAX_SOURCE_LINES) {
        if let Some(head) = line.strip_suffix('\\') {
            pending.push_str(head);
            pending.push(' ');
        } else {
            pending.push_str(line);
            lines.push(std::mem::take(&mut pending));
        }
    }
    if !pending.is_empty() {
        lines.push(pending);
    }
    lines
}

/// `#define NAME value` lines (object-like macros only).
fn defines(source: &str) -> BTreeMap<String, String> {
    logical_lines(source)
        .into_iter()
        .filter_map(|line| {
            let rest = line.trim_start().strip_prefix("#define")?.trim_start();
            let end = rest.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))?;
            if rest[end..].starts_with('(') {
                return None;
            }
            Some((rest[..end].to_owned(), rest[end..].trim().to_owned()))
        })
        .collect()
}

/// A C integer literal with an optional `u`, `l`, or `ui64` suffix, possibly
/// negated and parenthesized.
fn c_integer(literal: &str) -> Option<i64> {
    let trimmed = literal.trim().trim_matches(['(', ')']).trim();
    let (negative, digits) = match trimmed.strip_prefix('-') {
        Some(rest) => (true, rest.trim()),
        None => (false, trimmed),
    };
    let digits = digits
        .trim_end_matches("ui64")
        .trim_end_matches(['u', 'U', 'l', 'L']);
    let value = match digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
    {
        Some(hex) => i64::from_str_radix(hex, 16).ok()?,
        None => digits.parse().ok()?,
    };
    Some(if negative { -value } else { value })
}

/// A literal, or a macro whose value is one (resolved up to four levels).
fn resolve(token: &str, macros: &BTreeMap<String, String>) -> i64 {
    let mut current = token.trim().to_owned();
    for _ in 0..4 {
        if let Some(value) = c_integer(&current) {
            return value;
        }
        let key = current.trim_matches(['(', ')']).trim().to_owned();
        let next = macros
            .get(&key)
            .unwrap_or_else(|| panic!("{key} is neither a literal nor a known macro"));
        current = next.trim().to_owned();
    }
    panic!("{token} does not resolve to a literal");
}

/// The comma-separated arguments of `NAME(...)` in `text`.
fn call_arguments<'a>(text: &'a str, name: &str) -> Option<Vec<&'a str>> {
    let start = text.find(&format!("{name}("))? + name.len() + 1;
    let end = start + text[start..].find(')')?;
    Some(text[start..end].split(',').map(str::trim).collect())
}

/// The body of the C function `name` (from its definition's `{` to the
/// matching `}`), or `None` when the source has no definition.
fn function_body<'a>(source: &'a str, name: &str) -> Option<&'a str> {
    let mut search = 0;
    while let Some(found) = source[search..].find(&format!("{name}(")) {
        let at = search + found;
        search = at + name.len();
        let before = source[..at].chars().next_back();
        if before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_') {
            continue;
        }
        let close = at + source[at..].find(')')?;
        let after = source[close + 1..].trim_start();
        if !after.starts_with('{') {
            continue;
        }
        let open = close + 1 + source[close + 1..].find('{')?;
        let mut depth = 0usize;
        for (offset, c) in source[open..].char_indices() {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(&source[open..=open + offset]);
                    }
                }
                _ => {}
            }
        }
        return None;
    }
    None
}

// ---- Decoding -------------------------------------------------------------------

/// Instructions decoded from `bytes` at `ip`, stopping at the end, at an
/// invalid instruction, or after [`MAX_DECODED`].
fn decode_all(bytes: &[u8], ip: u64) -> Vec<Instruction> {
    let mut decoder = Decoder::with_ip(64, bytes, ip, DecoderOptions::NONE);
    let mut instructions = Vec::new();
    while decoder.can_decode() && instructions.len() < MAX_DECODED {
        let instruction = decoder.decode();
        if instruction.is_invalid() {
            break;
        }
        instructions.push(instruction);
    }
    instructions
}

/// The one instruction at `offset`, or `None` when it is invalid or runs
/// past the end.
fn decode_one(bytes: &[u8], offset: usize) -> Option<Instruction> {
    let mut decoder = Decoder::with_ip(
        64,
        bytes.get(offset..)?,
        offset as u64,
        DecoderOptions::NONE,
    );
    let instruction = decoder.decode();
    (!instruction.is_invalid()).then_some(instruction)
}

fn intel(instruction: &Instruction) -> String {
    let mut formatter = IntelFormatter::new();
    let mut output = String::new();
    formatter.format(instruction, &mut output);
    output
}

fn writes(access: OpAccess) -> bool {
    matches!(
        access,
        OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite
    )
}

fn register_name(register: Register) -> String {
    format!("{register:?}").to_ascii_lowercase()
}

/// The one-byte stores through a non-stack address in `instructions`.
fn byte_stores(instructions: &[Instruction]) -> Vec<usize> {
    let mut factory = InstructionInfoFactory::new();
    instructions
        .iter()
        .enumerate()
        .filter(|(_, instruction)| {
            let info = factory.info(instruction);
            info.used_memory().iter().any(|memory| {
                writes(memory.access())
                    && memory.memory_size().size() == 1
                    && !matches!(memory.base().full_register(), Register::RSP | Register::RIP)
            })
        })
        .map(|(index, _)| index)
        .collect()
}

/// Blocks [`last_definition`] enters through a branch, at most.
const MAX_BRANCH_HOPS: usize = 8;

/// Whether control never falls through `instruction` to the next one.
fn ends_flow(instruction: &Instruction) -> bool {
    matches!(
        instruction.flow_control(),
        FlowControl::Return
            | FlowControl::UnconditionalBranch
            | FlowControl::IndirectBranch
            | FlowControl::Interrupt
    )
}

/// The index of the last instruction before `before`, on a path to it, that
/// writes the full register `register`. The scan runs backward; where the
/// instruction above a block cannot fall into it (`ret`, `jmp`), it continues
/// from the nearest earlier branch to that block instead, at most
/// [`MAX_BRANCH_HOPS`] times. Branches from later in the code are not
/// followed, which suits the straight-line fixture functions read here.
fn last_definition(
    instructions: &[Instruction],
    before: usize,
    register: Register,
) -> Option<usize> {
    let mut factory = InstructionInfoFactory::new();
    let mut index = before.min(instructions.len());
    let mut hops = 0;
    while index > 0 {
        let candidate = index - 1;
        let instruction = &instructions[candidate];
        if ends_flow(instruction) && candidate + 1 < instructions.len() {
            if hops == MAX_BRANCH_HOPS {
                return None;
            }
            hops += 1;
            let start = instructions[candidate + 1].ip();
            let branch = (0..candidate).rev().find(|&at| {
                let jump = &instructions[at];
                matches!(
                    jump.flow_control(),
                    FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch
                ) && jump.op0_kind() == OpKind::NearBranch64
                    && jump.near_branch_target() == start
            })?;
            index = branch + 1;
            continue;
        }
        if factory
            .info(instruction)
            .used_registers()
            .iter()
            .any(|used| used.register().full_register() == register && writes(used.access()))
        {
            return Some(candidate);
        }
        index = candidate;
    }
    None
}

/// Calls to [`constant_value`] nested inside one another, at most.
const MAX_CONSTANT_DEPTH: usize = 4;

fn is_immediate(kind: OpKind) -> bool {
    matches!(
        kind,
        OpKind::Immediate8
            | OpKind::Immediate16
            | OpKind::Immediate32
            | OpKind::Immediate64
            | OpKind::Immediate8to16
            | OpKind::Immediate8to32
            | OpKind::Immediate8to64
            | OpKind::Immediate32to64
    )
}

/// The value `register` holds before instruction `before` when its last
/// definition makes it a constant: `mov r, imm`, `xor r, r`, or `imul r, s,
/// imm` with a zero factor or a constant `s`. MSVC at /Od addresses a
/// constant array index this way (`mov eax, 8; imul rax, rax, 0Eh; mov
/// [rcx+rax+70h], rdx`). The depth is bounded by [`MAX_CONSTANT_DEPTH`].
fn constant_value(
    instructions: &[Instruction],
    before: usize,
    register: Register,
    depth: usize,
) -> Option<u64> {
    if depth == 0 || register == Register::None {
        return None;
    }
    let index = last_definition(instructions, before, register.full_register())?;
    let instruction = &instructions[index];
    match instruction.mnemonic() {
        Mnemonic::Mov if instruction.op_count() == 2 && is_immediate(instruction.op1_kind()) => {
            Some(instruction.immediate(1))
        }
        Mnemonic::Xor
            if instruction.op_count() == 2
                && instruction.op0_kind() == OpKind::Register
                && instruction.op1_kind() == OpKind::Register
                && instruction.op0_register() == instruction.op1_register() =>
        {
            Some(0)
        }
        Mnemonic::Imul
            if instruction.op_count() == 3
                && instruction.op1_kind() == OpKind::Register
                && is_immediate(instruction.op2_kind()) =>
        {
            let factor = instruction.immediate(2);
            if factor == 0 {
                return Some(0);
            }
            let source =
                constant_value(instructions, index, instruction.op1_register(), depth - 1)?;
            Some(source.wrapping_mul(factor))
        }
        _ => None,
    }
}

/// The registers of an instruction's memory address (base, then index)
/// whose value is not a known constant before it.
fn variable_address_registers(instructions: &[Instruction], at: usize) -> Vec<Register> {
    let instruction = &instructions[at];
    [instruction.memory_base(), instruction.memory_index()]
        .into_iter()
        .filter(|&register| {
            register != Register::None
                && constant_value(instructions, at, register, MAX_CONSTANT_DEPTH).is_none()
        })
        .collect()
}

/// An instruction's memory displacement plus `scale * index` when the index
/// register holds a known constant.
fn effective_displacement(instructions: &[Instruction], at: usize) -> Option<u64> {
    let instruction = &instructions[at];
    let displacement = instruction.memory_displacement64();
    match instruction.memory_index() {
        Register::None => Some(displacement),
        index => {
            let value = constant_value(instructions, at, index, MAX_CONSTANT_DEPTH)?;
            Some(
                displacement
                    .wrapping_add(value.wrapping_mul(u64::from(instruction.memory_index_scale()))),
            )
        }
    }
}

/// Whether `register`, before instruction `at`, holds a pointer loaded from
/// `[base + displacement]` ([`is_pointer_load`]), directly or through a
/// spill to a stack slot and a reload from it (MSVC /Od keeps locals there).
/// A slot matches by its RSP displacement within the function's body, and
/// at most [`MAX_CONSTANT_DEPTH`] spills are followed.
fn loaded_through(
    instructions: &[Instruction],
    at: usize,
    register: Register,
    displacement: u64,
) -> bool {
    let (mut at, mut register) = (at, register.full_register());
    for _ in 0..MAX_CONSTANT_DEPTH {
        let Some(definition) = last_definition(instructions, at, register) else {
            return false;
        };
        let load = &instructions[definition];
        if is_pointer_load(load, displacement) {
            return true;
        }
        let reload = load.mnemonic() == Mnemonic::Mov
            && load.op_count() == 2
            && load.op0_kind() == OpKind::Register
            && load.op1_kind() == OpKind::Memory
            && load.memory_base() == Register::RSP
            && load.memory_index() == Register::None;
        if !reload {
            return false;
        }
        let slot = load.memory_displacement64();
        let Some(spill) = (0..definition).rev().find(|&index| {
            let store = &instructions[index];
            store.mnemonic() == Mnemonic::Mov
                && store.op_count() == 2
                && store.op0_kind() == OpKind::Memory
                && store.memory_base() == Register::RSP
                && store.memory_index() == Register::None
                && store.memory_displacement64() == slot
                && store.op1_kind() == OpKind::Register
        }) else {
            return false;
        };
        register = instructions[spill].op1_register().full_register();
        at = spill;
    }
    false
}

/// Whether `instruction` is `mov r64, qword ptr [base + displacement]` with
/// no index, from a non-stack base.
fn is_pointer_load(instruction: &Instruction, displacement: u64) -> bool {
    instruction.mnemonic() == Mnemonic::Mov
        && instruction.op_count() == 2
        && instruction.op0_kind() == OpKind::Register
        && instruction.op0_register().is_gpr64()
        && instruction.op1_kind() == OpKind::Memory
        && instruction.memory_index() == Register::None
        && instruction.memory_displacement64() == displacement
        && !matches!(
            instruction.memory_base(),
            Register::RSP | Register::RIP | Register::None
        )
}

// ---- Always-run checks ------------------------------------------------------------

#[test]
fn research_manifests_are_consistent() {
    for (stem, sources) in MANIFESTS {
        let manifest = manifest(stem);
        assert_eq!(text(&manifest, "manifest"), MANIFEST_KIND, "{stem}");
        assert_eq!(number(&manifest, "version"), 1, "{stem}");
        assert_eq!(text(&manifest, "source"), sources[0], "{stem}");
        for source in sources {
            assert!(fixture_dir().join(source).is_file(), "{source} is missing");
        }
        let accepted = strings(&manifest, "accepted_by");
        assert!(!accepted.is_empty(), "{stem}");
        assert!(
            accepted.iter().all(|id| id.starts_with("T20-M")),
            "{stem}: {accepted:?}"
        );
        if manifest.get("builds").is_some() {
            assert_eq!(strings(&manifest, "builds"), BUILDS, "{stem}");
        }
        if manifest.get("functions").is_some() {
            let functions = strings(&manifest, "functions");
            assert_sorted_unique(&functions, stem);
            let exports = strings(&manifest, "exports");
            assert_sorted_unique(&exports, stem);
            for name in &exports {
                assert!(
                    functions.contains(name),
                    "{stem}: export {name} is unlisted"
                );
            }
        }
        // "exploitable" may appear only where a manifest forbids it.
        let mut leaves = Vec::new();
        string_leaves(&manifest, stem, &mut leaves);
        for (path, value) in &leaves {
            if path.ends_with(".notes") || path.contains(".forbidden_words") {
                continue;
            }
            assert!(
                !value.to_ascii_lowercase().contains("exploitable"),
                "{path} says {value:?}"
            );
        }
    }

    let crash = manifest("crash");
    let functions = strings(&crash, "functions");
    for site in array(&crash, "fault_sites") {
        assert!(functions.contains(&text(site, "function")), "{site}");
    }
    for caller in array(&crash, "callers") {
        assert!(functions.contains(&text(caller, "function")));
        for callee in strings(caller, "calls") {
            assert!(functions.contains(&callee), "{callee}");
        }
    }
    let kernel = field(&crash, "kernel");
    let kernel_functions = strings(kernel, "functions");
    assert_sorted_unique(&kernel_functions, "kernel functions");
    assert_eq!(strings(kernel, "builds"), BUILDS);
    for name in [
        text(kernel, "entry"),
        text(kernel, "ioctl_dispatch"),
        text(field(kernel, "planted_bug"), "handler"),
    ] {
        assert!(kernel_functions.contains(&name), "{name}");
    }
    for row in array(kernel, "dispatch") {
        assert!(kernel_functions.contains(&text(row, "function")));
    }
    for ioctl in array(kernel, "ioctls") {
        assert!(kernel_functions.contains(&text(ioctl, "handler")));
    }
    let planted: Vec<_> = array(kernel, "ioctls")
        .iter()
        .filter(|ioctl| flag(ioctl, "planted_bug"))
        .collect();
    assert_eq!(planted.len(), 1, "exactly one planted kernel bug");
    assert_eq!(
        text(planted[0], "handler"),
        text(field(kernel, "planted_bug"), "handler")
    );
    assert_eq!(
        text(planted[0], "macro"),
        text(field(kernel, "planted_bug"), "ioctl")
    );

    let fuzz = manifest("fuzz");
    let target = field(&fuzz, "target");
    assert!(strings(&fuzz, "functions").contains(&text(target, "function")));
    assert!(strings(&fuzz, "exports").contains(&text(target, "export")));
    assert_eq!(
        text(field(&fuzz, "planted_bug"), "function"),
        text(target, "function")
    );

    let harden = manifest("harden");
    let harden_functions = strings(&harden, "functions");
    assert!(harden_functions.contains(&text(&harden, "cookie_function")));
    for name in strings(&harden, "cfg_targets") {
        assert!(harden_functions.contains(&name));
    }
    let mut names = BTreeSet::new();
    let mut keys: Option<(Vec<String>, Vec<String>)> = None;
    for variant in array(&harden, "variants") {
        assert!(names.insert(text(variant, "name")), "duplicate variant");
        let facts: Vec<String> = field(variant, "facts")
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        let statuses: Vec<String> = field(variant, "statuses")
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        match &keys {
            Some(previous) => assert_eq!(previous, &(facts, statuses), "variant keys"),
            None => keys = Some((facts, statuses)),
        }
    }

    let gadgets = manifest("gadgets");
    assert_eq!(text(field(&gadgets, "image"), "machine"), "x64");
    let advisories = manifest("advisories");
    assert_eq!(
        text(field(&advisories, "database"), "file"),
        text(&advisories, "source")
    );
}

#[test]
fn research_sources_are_self_contained_and_never_run() {
    let allowed: BTreeMap<&str, &[&str]> = BTreeMap::from([
        ("crash_oob.c", &[][..]),
        ("harden.c", &[][..]),
        ("fuzz_target.c", &[][..]),
        ("driver_bug.c", &["\"kernel_min.h\""][..]),
    ]);
    for (source, includes) in &allowed {
        let body = source_text(source);
        let found: Vec<&str> = body
            .lines()
            .filter_map(|line| line.trim_start().strip_prefix("#include"))
            .map(str::trim)
            .collect();
        assert_eq!(found, *includes, "{source} includes");
        for forbidden in ["#pragma comment", "__asm", "LoadLibrary", "CreateProcess"] {
            assert!(!body.contains(forbidden), "{source} uses {forbidden}");
        }
        assert!(
            body.contains("never loaded") || body.contains("is ever loaded"),
            "{source} must say that nothing built from it is loaded"
        );
        assert!(body.contains("T20-P6"), "{source} names its package");
    }
    // The two fixtures a milestone may run say where: in a guest only.
    for source in ["fuzz_target.c", "driver_bug.c"] {
        assert!(
            source_text(source).contains("ALETHEIA_DYNAMIC_GUEST=1"),
            "{source} must name the guest gate"
        );
    }
    // driver_bug.c shares P5's header and .def rather than copying them.
    let driver_bug = source_text("driver_bug.c");
    assert!(!driver_bug.contains("typedef struct _IRP"));
    assert!(driver_bug.contains("ntoskrnl_subset.def"));
    // The advisory file and the gadget text hold no binary data.
    for name in ["advisories_fixture.jsonl", "gadgets.hex"] {
        let raw = fs::read(fixture_dir().join(name)).unwrap();
        assert!(
            raw.iter()
                .all(|&byte| byte == b'\n' || byte == b'\r' || (0x20..0x7f).contains(&byte)),
            "{name} is printable ASCII"
        );
    }
}

// ---- Crash triage ------------------------------------------------------------------

/// Section 4.18's register classes.
fn classify_value(value: u64, null_limit: u64, regions: &[(u64, u64)]) -> &'static str {
    if value < null_limit {
        return "NullPage";
    }
    let top = value >> 47;
    if top != 0 && top != 0x1_ffff {
        return "NonCanonical";
    }
    if regions
        .iter()
        .any(|&(base, size)| value >= base && value - base < size)
    {
        "Plausible"
    } else {
        "UnmappedInDump"
    }
}

#[test]
fn crash_synthetic_functions_decode_as_described() {
    let manifest = manifest("crash");
    let mut factory = InstructionInfoFactory::new();
    for function in array(&manifest, "synthetic") {
        let name = text(function, "name");
        let bytes = hex_bytes(text(function, "hex"));
        let instructions = decode_all(&bytes, 0);
        let texts: Vec<String> = instructions.iter().map(intel).collect();
        assert_eq!(texts, strings(function, "instructions"), "{name}");
        assert_eq!(
            instructions.iter().map(Instruction::len).sum::<usize>(),
            bytes.len(),
            "{name}: every byte decodes"
        );
        let fault = instructions
            .iter()
            .position(|instruction| instruction.ip() == number(function, "fault_offset"))
            .unwrap_or_else(|| panic!("{name}: no instruction at the fault offset"));
        assert_eq!(texts[fault], text(function, "fault_instruction"), "{name}");
        assert_eq!(
            byte_stores(&instructions),
            vec![fault],
            "{name}: one byte store"
        );
        assert_eq!(text(function, "access"), "write");
        let store = &instructions[fault];
        let mut bad = vec![register_name(store.memory_base())];
        if store.memory_index() != Register::None {
            bad.push(register_name(store.memory_index()));
        }
        assert_eq!(bad, strings(function, "bad_operands"), "{name}");
        assert_eq!(
            store.memory_index() != Register::None,
            flag(function, "slice_barrier"),
            "{name}: an indexed store is where the slice stops"
        );
        let info = factory.info(store);
        assert!(
            info.used_memory()
                .iter()
                .any(|memory| writes(memory.access()))
        );
        match field(function, "origin") {
            Value::Null => {
                assert_eq!(text(function, "expected_diagnostic"), "SliceBarrier");
            }
            origin => {
                assert_eq!(text(origin, "kind"), "load_through_argument");
                let argument = number(origin, "argument") as usize;
                let offset = number(origin, "offset");
                let load = instructions
                    .iter()
                    .position(|instruction| {
                        instruction.ip() == number(origin, "instruction_offset")
                    })
                    .unwrap();
                assert!(is_pointer_load(&instructions[load], offset), "{name}");
                assert_eq!(
                    instructions[load].memory_base(),
                    ARGUMENT_REGISTERS[argument],
                    "{name}: the load reads argument {argument}"
                );
                assert_eq!(
                    last_definition(&instructions, fault, store.memory_base()),
                    Some(load),
                    "{name}: the stored-through register comes from the load"
                );
                assert_eq!(
                    text(origin, "text"),
                    format!("load through argument {argument} at offset {offset}")
                );
            }
        }
        for hint in strings(function, "allowed_hints") {
            assert!(CRASH_HINTS.contains(&hint), "{hint}");
        }
        assert_eq!(
            hex_field(function, "exception_code"),
            EXCEPTION_CODES[0].1,
            "{name}"
        );
    }
}

/// The MSVC /Od addressing shapes the gated checks see, hand-assembled.
#[test]
fn constant_index_addressing_is_recognized() {
    // mov eax,1; imul rax,rax,0; mov rcx,[rsp+8]; mov rcx,[rcx+8];
    // mov [rax+rcx],dl; ret: target[0] at /Od.
    let constant = decode_all(
        &hex_bytes("b801000000486bc000488b4c2408488b4908881408c3"),
        0,
    );
    let store = byte_stores(&constant);
    assert_eq!(store.len(), 1);
    assert_eq!(
        variable_address_registers(&constant, store[0]),
        [Register::RCX],
        "the constant register drops out"
    );
    assert_eq!(
        constant_value(&constant, store[0], Register::RAX, MAX_CONSTANT_DEPTH),
        Some(0)
    );
    // mov rax,[rsp+8]; mov rax,[rax+8]; mov rcx,[rsp+10h]; mov [rax+rcx],dl:
    // target[index].
    let indexed = decode_all(&hex_bytes("488b442408488b4008488b4c2410881408c3"), 0);
    let store = byte_stores(&indexed);
    assert_eq!(
        variable_address_registers(&indexed, store[0]),
        [Register::RAX, Register::RCX]
    );
    assert_eq!(effective_displacement(&indexed, store[0]), None);
    // mov eax,8; imul rax,rax,0Eh; mov rcx,[rsp+70h]; mov [rcx+rax+70h],rdx:
    // MajorFunction[IRP_MJ_DEVICE_CONTROL] at /Od.
    let slot = decode_all(&hex_bytes("b808000000486bc00e488b4c24704889540170"), 0);
    assert_eq!(effective_displacement(&slot, 3), Some(0xe0));
    // xor edx,edx; mov [rcx+rdx*8+70h],rax: a zeroed index.
    let zeroed = decode_all(&hex_bytes("33d2488944d170"), 0);
    assert_eq!(effective_displacement(&zeroed, 1), Some(0x70));
    // An index loaded from memory is not a constant.
    let loaded = decode_all(&hex_bytes("488b10488944d170"), 0);
    assert_eq!(effective_displacement(&loaded, 1), None);
    // mov rax,[rsp+40h]; mov rax,[rax+20h]; mov [rsp+28h],rax;
    // mov rax,[rsp+28h]; mov eax,[rax]: a pointer spilled and reloaded.
    let spilled = decode_all(&hex_bytes("488b442440488b40204889442428488b4424288b00"), 0);
    assert!(loaded_through(&spilled, 4, Register::RAX, 0x20));
    assert!(!loaded_through(&spilled, 4, Register::RAX, 0x18));
    // The same reload with no spill before it proves nothing.
    let unspilled = decode_all(&hex_bytes("488b4424288b00"), 0);
    assert!(!loaded_through(&unspilled, 1, Register::RAX, 0x20));
    // mov rbx,[rcx+20h]; cmp dword ptr [rcx+10h],4; jae 10h;
    // mov rbx,[rsp+40h]; ret; 10h: mov eax,[rbx]. The restore before the
    // early `ret` is not on the path to the read; the branch is.
    let branched = decode_all(&hex_bytes("488b5920837910047306488b5c2440c38b03"), 0);
    assert_eq!(branched.len(), 6);
    assert_eq!(last_definition(&branched, 5, Register::RBX), Some(0));
    assert!(loaded_through(&branched, 5, Register::RBX, 0x20));
    // Without the branch the read's block is unreachable from above.
    let unreached = decode_all(&hex_bytes("488b5920c38b03"), 0);
    assert_eq!(last_definition(&unreached, 2, Register::RBX), None);
}

#[test]
fn crash_register_cases_follow_the_classification() {
    let manifest = manifest("crash");
    let classification = field(&manifest, "classification");
    let null_limit = hex_field(classification, "null_page_limit");
    assert_eq!(null_limit, 0x10000, "section 4.18's null page");
    let regions: Vec<(u64, u64)> = array(&manifest, "dump_regions")
        .iter()
        .map(|region| (hex_field(region, "base"), hex_field(region, "size")))
        .collect();
    let synthetic: BTreeSet<&str> = array(&manifest, "synthetic")
        .iter()
        .map(|function| text(function, "name"))
        .collect();
    let classes = strings(classification, "classes");
    let mut buckets: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for case in array(&manifest, "register_cases") {
        let value = hex_field(case, "value");
        let class = classify_value(value, null_limit, &regions);
        assert_eq!(class, text(case, "class"), "{case}");
        assert!(classes.contains(&class));
        let function = text(case, "function");
        assert!(synthetic.contains(function), "{case}");
        buckets
            .entry(text(case, "bucket"))
            .or_default()
            .insert(function);
    }
    // A bucket is one fault RVA: the same function in one bucket, different
    // functions in different buckets.
    let mut seen = BTreeSet::new();
    for (bucket, functions) in &buckets {
        assert_eq!(functions.len(), 1, "bucket {bucket}");
        assert!(seen.insert(functions.first().copied()), "bucket {bucket}");
    }
    assert!(buckets.len() >= 2, "two fault RVAs give two buckets");
    let exec = field(&manifest, "exec_case");
    assert_eq!(
        classify_value(hex_field(exec, "rip"), null_limit, &regions),
        text(exec, "class")
    );
    assert_eq!(text(exec, "hint"), "ExecAv");
    assert!(!flag(exec, "slice"));
    for (name, code) in ACCESS_CODES {
        assert_eq!(number(field(&manifest, "access_codes"), name), code);
    }
    let codes = array(&manifest, "exception_codes");
    assert_eq!(codes.len(), EXCEPTION_CODES.len());
    for (entry, (name, code)) in codes.iter().zip(EXCEPTION_CODES) {
        assert_eq!(text(entry, "name"), name);
        assert_eq!(hex_field(entry, "code"), code);
        let object = entry.as_object().unwrap();
        for (key, hint) in object {
            if key.starts_with("hint") {
                assert!(CRASH_HINTS.contains(&hint.as_str().unwrap()), "{hint}");
            }
        }
    }
    assert_eq!(text(&manifest, "hint_label"), "heuristic");
    assert_eq!(strings(&manifest, "forbidden_words"), ["exploitable"]);
    let diagnostics: BTreeSet<&str> = array(&manifest, "dump_cases")
        .iter()
        .map(|case| text(case, "expected_diagnostic"))
        .collect();
    assert_eq!(
        diagnostics,
        BTreeSet::from(["ModuleMismatch", "NoExceptionRecord"])
    );
    for site in array(&manifest, "fault_sites") {
        for hint in strings(site, "allowed_hints") {
            assert!(CRASH_HINTS.contains(&hint));
        }
        assert_eq!(flag(site, "indexed"), flag(site, "slice_barrier"), "{site}");
        assert_eq!(
            site.get("origin").is_some_and(Value::is_null),
            flag(site, "indexed")
        );
    }
    // The fault sites' struct offset is the holder's `target` member.
    let holder = field(&manifest, "holder");
    let target = array(holder, "members")
        .iter()
        .find(|member| text(member, "name") == "target")
        .unwrap();
    for site in array(&manifest, "fault_sites") {
        assert_eq!(
            number(field(site, "address_load"), "offset"),
            number(target, "offset")
        );
    }
    let source = source_text("crash_oob.c");
    assert!(source.contains("uint8_t *target; // offset 8"));
    assert!(source.contains("holder->target[0] = value;"));
    assert!(source.contains("holder->target[index] = value;"));
}

#[test]
fn driver_bug_ioctls_follow_ctl_code_and_the_source() {
    let manifest = manifest("crash");
    let kernel = field(&manifest, "kernel");
    let source = source_text("driver_bug.c");
    let header = source_text("kernel_min.h");
    let mut macros = defines(&header);
    macros.extend(defines(&source));
    let lines = logical_lines(&source);
    let mut codes = BTreeSet::new();
    for ioctl in array(kernel, "ioctls") {
        let name = text(ioctl, "macro");
        let line = lines
            .iter()
            .find(|line| line.trim_start().starts_with(&format!("#define {name} ")))
            .unwrap_or_else(|| panic!("driver_bug.c does not define {name}"));
        let arguments = call_arguments(line, "CTL_CODE").expect("a CTL_CODE");
        assert_eq!(arguments.len(), 4, "{name}");
        let parts: Vec<u64> = arguments
            .iter()
            .map(|argument| u64::try_from(resolve(argument, &macros)).unwrap())
            .collect();
        let code = (parts[0] << 16) | (parts[3] << 14) | (parts[1] << 2) | parts[2];
        assert_eq!(code, number(ioctl, "code"), "{name}");
        assert_eq!(format!("{code:#x}"), text(ioctl, "code_hex"), "{name}");
        assert_eq!(parts[0], number(ioctl, "device_type"), "{name}");
        assert_eq!(parts[1], number(ioctl, "function"), "{name}");
        assert_eq!(parts[2], number(ioctl, "method"), "{name}");
        assert_eq!(parts[3], number(ioctl, "access"), "{name}");
        assert_eq!(
            u64::try_from(resolve(text(ioctl, "method_name"), &macros)).unwrap(),
            parts[2]
        );
        assert!(codes.insert(code), "{name} duplicates a code");
        // Its case calls its handler.
        let case = source
            .find(&format!("case {name}:"))
            .unwrap_or_else(|| panic!("no case for {name}"));
        let end = case + source[case..].find("break;").unwrap();
        assert!(
            source[case..end].contains(&format!("{}(", text(ioctl, "handler"))),
            "{name} does not reach {}",
            text(ioctl, "handler")
        );
        let body = function_body(&source, text(ioctl, "handler"))
            .unwrap_or_else(|| panic!("no body for {}", text(ioctl, "handler")));
        match field(ioctl, "probe") {
            Value::Null => assert!(!body.contains("ProbeFor"), "{name}"),
            probe => {
                assert!(body.contains(&format!("{}(", probe.as_str().unwrap())));
                assert!(body.contains("__try") && body.contains("__except"));
            }
        }
        // The METHOD_NEITHER handlers are the only readers of
        // Type3InputBuffer; only the planted one has no probe.
        assert_eq!(
            body.contains("Type3InputBuffer"),
            parts[2] == u64::try_from(resolve("METHOD_NEITHER", &macros)).unwrap(),
            "{name}"
        );
    }
    let readers: Vec<&str> = [
        "bug_ioctl_get_version",
        "bug_ioctl_query_probed",
        "bug_ioctl_query_unprobed",
        "BugDispatchDeviceControl",
        "DriverEntry",
    ]
    .into_iter()
    .filter(|name| {
        let body = function_body(&source, name).unwrap();
        body.contains("Type3InputBuffer") && !body.contains("ProbeFor")
    })
    .collect();
    assert_eq!(readers, ["bug_ioctl_query_unprobed"], "one unprobed reader");

    let planted = field(kernel, "planted_bug");
    assert_eq!(
        number(planted, "stack_location_offset"),
        u64::from(layout::IOCTL_TYPE3_INPUT_BUFFER.offset)
    );
    assert_eq!(
        layout::IOCTL_TYPE3_INPUT_BUFFER.member,
        "Parameters.DeviceIoControl.Type3InputBuffer"
    );
    assert_eq!(text(planted, "field"), "Type3InputBuffer");
    assert_eq!(number(planted, "size"), 4, "a ULONG read");
    assert_eq!(number(planted, "probe_calls"), 0);
    assert!(!flag(planted, "guarded_by_try"));
    let unprobed = function_body(&source, text(planted, "handler")).unwrap();
    assert!(unprobed.contains("*(ULONG *)stack->Parameters.DeviceIoControl.Type3InputBuffer"));
    assert!(!unprobed.contains("__try"));
    // A kernel-range pointer faults only when it is unmapped. A mapped one is
    // read, and the value goes back to the caller as IoStatus.Information.
    assert!(
        unprobed.contains(
            "*information = *(ULONG *)stack->Parameters.DeviceIoControl.Type3InputBuffer;"
        )
    );
    assert!(source.contains("irp->IoStatus.Information = information;"));
    let faults = field(planted, "faults_for_pointer_class");
    let classes: BTreeMap<&str, bool> = faults
        .as_object()
        .expect("faults_for_pointer_class is an object")
        .keys()
        .map(|class| (class.as_str(), flag(faults, class)))
        .collect();
    assert_eq!(
        classes,
        BTreeMap::from([
            ("valid", false),
            ("null", true),
            ("unmapped_user_range", true),
            ("unmapped_kernel_range", true),
            ("mapped_kernel_range", false),
        ])
    );
    let note = text(planted, "mapped_kernel_range_note");
    assert!(note.contains("without a fault") && note.contains("IoStatus.Information"));
    let bugcheck = field(planted, "expected_bugcheck");
    assert_eq!(hex_field(bugcheck, "code"), 0x50);
    assert_eq!(text(bugcheck, "for_pointer_class"), "unmapped_kernel_range");
    let header = source[..source.find("#include").unwrap()]
        .lines()
        .map(|line| line.trim_start_matches("//").trim())
        .collect::<Vec<_>>()
        .join(" ");
    assert!(header.contains("an unmapped kernel-range pointer faults in kernel mode"));
    assert!(header.contains(
        "A mapped kernel-range pointer is read without a fault, and its 4 bytes go back to \
         the caller in IoStatus.Information"
    ));
    assert!(!header.contains("or kernel-range pointer faults"));
    for hint in strings(planted, "allowed_hints") {
        assert!(CRASH_HINTS.contains(&hint));
    }

    // Dispatch slots follow the layout table and the source.
    for row in array(kernel, "dispatch") {
        let name = text(row, "name");
        let slot = if name == "DriverUnload" {
            assert!(source.contains(&format!("->DriverUnload = {};", text(row, "function"))));
            DriverSlot::DriverUnload
        } else {
            let major = layout::MAJOR_FUNCTION_NAMES
                .iter()
                .position(|known| *known == name)
                .unwrap_or_else(|| panic!("{name} is not an IRP_MJ name"));
            assert!(source.contains(&format!(
                "->MajorFunction[{name}] = {};",
                text(row, "function")
            )));
            DriverSlot::MajorFunction {
                major: u8::try_from(major).unwrap(),
            }
        };
        assert_eq!(
            slot.offset().map(u64::from),
            Some(number(row, "offset")),
            "{name}"
        );
    }
    // The device is the one P5's driver.c lacks: FILE_DEVICE_SECURE_OPEN.
    let device = field(kernel, "device");
    assert_eq!(
        u64::try_from(resolve("FILE_DEVICE_SECURE_OPEN", &macros)).unwrap(),
        number(device, "characteristics")
    );
    assert!(flag(device, "secure_open"));
    assert_eq!(
        u64::try_from(resolve("FILE_DEVICE_UNKNOWN", &macros)).unwrap(),
        number(device, "device_type")
    );
    let create = call_arguments(&source, "IoCreateDevice").unwrap();
    assert_eq!(create[3], "FILE_DEVICE_UNKNOWN");
    assert_eq!(create[4], "FILE_DEVICE_SECURE_OPEN");
    let wide = |macro_name: &str| {
        let value = &macros[macro_name];
        let literal = value
            .strip_prefix("L\"")
            .and_then(|rest| rest.strip_suffix('"'))
            .unwrap();
        literal.replace("\\\\", "\\")
    };
    assert_eq!(wide("BUG_DEVICE_NAME"), text(device, "name"));
    assert_eq!(
        wide("BUG_LINK_NAME"),
        text(field(kernel, "symbolic_link"), "name")
    );
    assert_eq!(
        text(field(kernel, "symbolic_link"), "target"),
        text(device, "name")
    );

    // Every import is a routine the shared .def exports, and the build
    // matches P5's driver manifest.
    let definition = source_text("ntoskrnl_subset.def");
    let exported: BTreeSet<&str> = definition
        .lines()
        .map(str::trim)
        .skip_while(|line| *line != "EXPORTS")
        .skip(1)
        .filter(|line| !line.is_empty() && !line.starts_with(';'))
        .collect();
    let imports = array(field(kernel, "imports"), "ntoskrnl.exe");
    for name in imports {
        let name = name.as_str().unwrap();
        assert!(
            exported.contains(name),
            "{name} is not in ntoskrnl_subset.def"
        );
    }
    let driver = manifest_driver();
    assert_eq!(field(kernel, "build"), field(&driver, "build"));
    assert_eq!(field(kernel, "target_kind"), field(&driver, "target_kind"));
}

/// T20-P5's driver manifest, whose build `driver_bug.c` reuses.
fn manifest_driver() -> Value {
    manifest("driver")
}

// ---- Fuzzing -----------------------------------------------------------------------

/// What the documented record format gives for one input: the result, the
/// bytes written inside `out`, and whether a byte lands past it.
struct FuzzOutcome {
    result: i64,
    out: Vec<u8>,
    writes_past_end: bool,
}

/// The format at the top of `fuzz_target.c`, with the planted check or the
/// fixed one.
fn fuzz_model(data: &[u8], capacity: usize, fixed_check: bool) -> FuzzOutcome {
    let fail = |result| FuzzOutcome {
        result,
        out: Vec::new(),
        writes_past_end: false,
    };
    if data.len() < 5 {
        return fail(-2);
    }
    if u16::from_le_bytes([data[0], data[1]]) != 0x5A46 {
        return fail(-3);
    }
    if data[2] != 1 {
        return fail(-4);
    }
    if data[3] & !0x0F != 0 {
        return fail(-5);
    }
    let length = usize::from(data[4]);
    let rejected = if fixed_check {
        length >= capacity
    } else {
        length > capacity
    };
    if rejected {
        return fail(-6);
    }
    if length > data.len() - 5 {
        return fail(-7);
    }
    let out = data[5..5 + length]
        .iter()
        .map(|&byte| {
            if (0x20..=0x7e).contains(&byte) {
                byte
            } else {
                b'?'
            }
        })
        .collect();
    FuzzOutcome {
        result: i64::try_from(length).unwrap(),
        out,
        writes_past_end: length >= capacity,
    }
}

#[test]
fn fuzz_seeds_follow_the_documented_format() {
    let manifest = manifest("fuzz");
    let source = source_text("fuzz_target.c");
    let macros = defines(&source);
    let format = field(&manifest, "format");
    assert_eq!(resolve("FUZZ_MAGIC", &macros), signed(format, "magic"));
    assert_eq!(hex_field(format, "magic_hex"), number(format, "magic"));
    assert_eq!(resolve("FUZZ_VERSION", &macros), signed(format, "version"));
    assert_eq!(
        resolve("FUZZ_FLAGS_MASK", &macros),
        signed(format, "flags_mask")
    );
    assert_eq!(
        resolve("FUZZ_HEADER_SIZE", &macros),
        signed(format, "header_size")
    );
    let results = field(&manifest, "results");
    for (key, value) in results.as_object().unwrap() {
        let name = format!("FUZZ_ERROR_{}", key.to_ascii_uppercase());
        assert_eq!(resolve(&name, &macros), value.as_i64().unwrap(), "{name}");
    }
    let capacity = usize::try_from(number(field(&manifest, "harness"), "out_capacity")).unwrap();
    let mut by_name = BTreeMap::new();
    let mut reached = BTreeSet::new();
    for seed in array(&manifest, "seeds") {
        let name = text(seed, "name");
        let data = hex_bytes(text(seed, "hex"));
        let outcome = fuzz_model(&data, capacity, false);
        assert_eq!(outcome.result, signed(seed, "result"), "{name}");
        assert_eq!(
            outcome.writes_past_end,
            flag(seed, "writes_past_end"),
            "{name}"
        );
        if let Some(out) = seed.get("out") {
            assert_eq!(to_hex(&outcome.out), out.as_str().unwrap(), "{name}");
        }
        if let Some(fixed) = seed.get("result_with_fixed_check") {
            assert_eq!(
                fuzz_model(&data, capacity, true).result,
                fixed.as_i64().unwrap(),
                "{name}"
            );
        }
        // With the fixed check no seed writes past the end.
        assert!(!fuzz_model(&data, capacity, true).writes_past_end, "{name}");
        reached.insert(outcome.result);
        assert!(
            by_name.insert(name, data).is_none(),
            "duplicate seed {name}"
        );
    }
    // Every result code is reached by some seed except the NULL one, which
    // needs a null pointer, not bytes.
    for (key, value) in results.as_object().unwrap() {
        if key != "null" {
            assert!(
                reached.contains(&value.as_i64().unwrap()),
                "{key} unreached"
            );
        }
    }
    let planted = field(&manifest, "planted_bug");
    let near = &by_name[text(planted, "near_seed")];
    let trigger = &by_name[text(planted, "trigger_seed")];
    assert_eq!(near.len(), trigger.len());
    let differing: Vec<usize> = (0..near.len()).filter(|&i| near[i] != trigger[i]).collect();
    assert_eq!(
        differing,
        vec![number(planted, "differing_offset") as usize],
        "the trigger is one byte from the near seed"
    );
    assert_eq!(
        number(format, "name_length_offset"),
        number(planted, "differing_offset")
    );
    assert!(fuzz_model(trigger, capacity, false).writes_past_end);
    assert!(!fuzz_model(near, capacity, false).writes_past_end);
    // The source carries the check as written, once, with its marker.
    let marker = text(planted, "marker");
    assert_eq!(source.matches(marker).count(), 1, "one planted bug");
    let marked = source.lines().find(|line| line.contains(marker)).unwrap();
    assert!(marked.contains(&format!("if ({})", text(planted, "check_as_written"))));
    assert!(marked.contains(text(planted, "check_needed")));
    let body = function_body(&source, text(planted, "function")).unwrap();
    assert!(body.contains(&format!("{};", text(planted, "write"))));
    assert_eq!(number(planted, "bytes_past_end"), 1);
    assert_eq!(
        text(field(&manifest, "live"), "gate"),
        "ALETHEIA_DYNAMIC_GUEST=1"
    );
    assert!(
        by_name.contains_key(text(field(&manifest, "live"), "start_seed")),
        "the live campaign starts from a listed seed"
    );
}

// ---- Hardening -----------------------------------------------------------------------

/// Section 4.20's table applied to a variant's facts (strict CFG rule).
fn hardening_statuses(facts: &Value, machine: &str) -> BTreeMap<String, String> {
    let fact = |key: &str| flag(facts, key);
    let on = |value: bool| if value { "Enabled" } else { "Disabled" };
    let mut statuses = BTreeMap::new();
    let mut put = |key: &str, value: &str| {
        statuses.insert(key.to_owned(), value.to_owned());
    };
    // A DYNAMIC_BASE image with relocations stripped is Disabled.
    let aslr = fact("dynamic_base") && !fact("relocs_stripped") && fact("relocations");
    put("aslr", on(aslr));
    put("dep", on(fact("nx_compat")));
    put("stack_cookies", on(fact("security_cookie")));
    if machine == "x64" {
        let cfg = match (
            fact("guard_cf"),
            fact("cf_instrumented"),
            fact("cfg_functions"),
        ) {
            (true, true, true) => "Enabled",
            (false, false, false) => "Disabled",
            _ => "Unknown",
        };
        put("cfg", cfg);
        put("cet", on(fact("cet_compat")));
        put("safeseh", "NotApplicable");
        put("signing", on(fact("certificate")));
        put("force_integrity", on(fact("force_integrity")));
        put("appcontainer", on(fact("appcontainer")));
        put("wx_sections", on(fact("wx_sections")));
    } else {
        let safeseh = if fact("no_seh") {
            "NotApplicable"
        } else {
            on(fact("se_handler_table") && fact("se_handler_count_nonzero"))
        };
        put("safeseh", safeseh);
    }
    statuses
}

fn status_map(value: &Value) -> BTreeMap<String, String> {
    value
        .as_object()
        .unwrap()
        .iter()
        .map(|(key, value)| (key.clone(), value.as_str().unwrap().to_owned()))
        .collect()
}

#[test]
fn harden_statuses_follow_the_hardening_table() {
    let manifest = manifest("harden");
    let bits = field(&manifest, "bits");
    for (name, value) in PE_BITS {
        let declared = match field(bits, name) {
            Value::String(raw) => hex_number(raw),
            other => other.as_u64().unwrap(),
        };
        assert_eq!(declared, value, "{name}");
    }
    let variants = array(&manifest, "variants");
    let hardened = variants
        .iter()
        .find(|variant| text(variant, "name") == "hardened")
        .expect("a hardened baseline");
    // Each other variant turns off one property, so only its facts differ.
    let expected_differences: BTreeMap<&str, &[&str]> = BTreeMap::from([
        ("hardened", &[][..]),
        ("no_aslr", &["dynamic_base", "high_entropy_va"][..]),
        ("no_dep", &["nx_compat"][..]),
        ("no_cfg", &["cfg_functions", "guard_cf"][..]),
        ("no_cet", &["cet_compat"][..]),
        ("no_gs", &["cookie_in_function"][..]),
    ]);
    let base_facts = field(hardened, "facts").as_object().unwrap();
    for variant in variants {
        let name = text(variant, "name");
        let facts = field(variant, "facts");
        assert_eq!(
            hardening_statuses(facts, "x64"),
            status_map(field(variant, "statuses")),
            "{name}"
        );
        let differing: Vec<&str> = facts
            .as_object()
            .unwrap()
            .iter()
            .filter(|(key, value)| base_facts.get(*key) != Some(value))
            .map(|(key, _)| key.as_str())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        assert_eq!(
            differing, expected_differences[name],
            "{name}: facts that differ from the hardened build"
        );
        if text(field(variant, "statuses"), "cfg") == "Unknown" {
            assert_eq!(text(variant, "expected_diagnostic"), "HardeningUnknown");
        }
        for list in ["compiler_flags", "linker_flags"] {
            for switch in strings(variant, list) {
                assert!(switch.starts_with('/'), "{name}: {switch}");
            }
        }
    }
    for variant in array(field(&manifest, "x86"), "variants") {
        assert_eq!(
            hardening_statuses(field(variant, "facts"), "x86"),
            status_map(field(variant, "statuses")),
            "x86 {}",
            text(variant, "name")
        );
    }
    let offsets = field(field(&manifest, "x86"), "load_config_offsets");
    // IMAGE_LOAD_CONFIG_DIRECTORY32 (winnt.h).
    assert_eq!(number(offsets, "security_cookie"), 0x3c);
    assert_eq!(number(offsets, "se_handler_table"), 0x40);
    assert_eq!(number(offsets, "se_handler_count"), 0x44);

    // The policy example from section 4.20.
    let policy = field(&manifest, "policy");
    let example = field(policy, "example");
    let required = strings(example, "require");
    for (allow_unknown, key) in [
        (false, "failing_variants"),
        (true, "failing_variants_with_allow_unknown"),
    ] {
        let failing: Vec<&str> = variants
            .iter()
            .filter(|variant| {
                let statuses = field(variant, "statuses");
                required.iter().any(|check| match text(statuses, check) {
                    "Disabled" => true,
                    "Unknown" => !allow_unknown,
                    _ => false,
                })
            })
            .map(|variant| text(variant, "name"))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        assert_eq!(failing, strings(policy, key), "{key}");
    }
    assert!(!flag(example, "allow_unknown"));
    assert_eq!(number(policy, "exit_code_on_failure"), 4);
    // The source has what the switches act on.
    let source = source_text("harden.c");
    assert!(source.contains("char local[64];"));
    assert!(source.contains("harden_operations[which & 1u](value)"));
    for name in strings(&manifest, "cfg_targets") {
        assert!(source.contains(&format!("int {name}(int value)")));
    }
}

// ---- Gadgets ---------------------------------------------------------------------------

/// The bytes of `gadgets.hex`: comments from `#`, every other token one byte.
fn gadget_bytes() -> Vec<u8> {
    let text = source_text("gadgets.hex");
    let mut bytes = Vec::new();
    for line in text.lines().take(MAX_SOURCE_LINES) {
        let content = line.split('#').next().unwrap_or("");
        for token in content.split_whitespace() {
            assert!(
                token.len() == 2 && token.bytes().all(|byte| byte.is_ascii_hexdigit()),
                "gadgets.hex token {token:?} is not one hex byte"
            );
            assert!(bytes.len() < MAX_HEX_BYTES, "gadgets.hex is too large");
            bytes.push(u8::from_str_radix(token, 16).unwrap());
        }
    }
    bytes
}

fn ender_kind(instruction: &Instruction) -> Option<&'static str> {
    let indirect = matches!(instruction.op0_kind(), OpKind::Register | OpKind::Memory);
    match instruction.mnemonic() {
        Mnemonic::Ret => Some("ret"),
        Mnemonic::Jmp if indirect => Some("jmp"),
        Mnemonic::Call if indirect => Some("call"),
        _ => None,
    }
}

/// Every gadget under the manifest's rules: unique byte sequences, each with
/// all of its offsets.
fn enumerate_gadgets(
    bytes: &[u8],
    max_instructions: usize,
    lookback: usize,
) -> BTreeMap<String, BTreeSet<usize>> {
    let mut found: BTreeMap<String, BTreeSet<usize>> = BTreeMap::new();
    for end in 0..bytes.len() {
        let Some(ender) = decode_one(bytes, end) else {
            continue;
        };
        if ender_kind(&ender).is_none() {
            continue;
        }
        let stop = end + ender.len();
        for start in end.saturating_sub(lookback)..=end {
            let mut at = start;
            let mut body = 0;
            let mut ok = true;
            while at < end {
                match decode_one(bytes, at) {
                    Some(instruction)
                        if instruction.flow_control() == FlowControl::Next
                            && body + 1 < max_instructions =>
                    {
                        at += instruction.len();
                        body += 1;
                    }
                    _ => {
                        ok = false;
                        break;
                    }
                }
            }
            if ok && at == end {
                found
                    .entry(to_hex(&bytes[start..stop]))
                    .or_default()
                    .insert(start);
            }
        }
    }
    found
}

/// What the decoded instructions of one gadget do, under the manifest's
/// conventions.
struct GadgetEffects {
    sets: BTreeSet<String>,
    writes_memory: bool,
    pivot: bool,
    implicit_advance: u64,
}

fn gadget_effects(instructions: &[Instruction]) -> GadgetEffects {
    let mut factory = InstructionInfoFactory::new();
    let mut effects = GadgetEffects {
        sets: BTreeSet::new(),
        writes_memory: false,
        pivot: false,
        implicit_advance: 0,
    };
    for instruction in instructions {
        let info = factory.info(instruction);
        for used in info.used_registers() {
            let full = used.register().full_register();
            if writes(used.access()) && full.is_gpr64() && full != Register::RSP {
                effects.sets.insert(register_name(full));
            }
        }
        if info
            .used_memory()
            .iter()
            .any(|memory| writes(memory.access()) && memory.base().full_register() != Register::RSP)
        {
            effects.writes_memory = true;
        }
        for operand in 0..instruction.op_count() {
            if instruction.op_kind(operand) == OpKind::Register
                && instruction.op_register(operand).full_register() == Register::RSP
                && writes(info.op_access(operand))
            {
                effects.pivot = true;
            }
        }
        match instruction.mnemonic() {
            Mnemonic::Pop => effects.implicit_advance += 8,
            Mnemonic::Ret => {
                effects.implicit_advance += 8;
                if instruction.op_count() == 1 {
                    effects.implicit_advance += u64::from(instruction.immediate16());
                }
            }
            _ => {}
        }
    }
    effects
}

#[test]
fn gadgets_hex_parses_and_matches_the_manifest() {
    let manifest = manifest("gadgets");
    let bytes = gadget_bytes();
    let section = field(&manifest, "section");
    assert_eq!(
        bytes.len() as u64,
        hex_field(section, "size"),
        "section size"
    );
    assert_eq!(text(section, "name"), ".text");
    assert!(flag(section, "executable"));
    let rules = field(&manifest, "rules");
    let max_instructions = number(rules, "max_instructions") as usize;
    assert_eq!(max_instructions, 8, "section 4.15's default");
    assert!(flag(rules, "ender_counts_as_instruction"));
    let lookback = number(rules, "lookback_bytes") as usize;
    assert!(
        lookback >= 15 * (max_instructions - 1),
        "lookback covers the body"
    );
    let threshold = number(rules, "pivot_threshold");

    let found = enumerate_gadgets(&bytes, max_instructions, lookback);
    let listed: BTreeMap<String, BTreeSet<usize>> = array(&manifest, "gadgets")
        .iter()
        .map(|gadget| {
            let offsets = strings(gadget, "offsets")
                .into_iter()
                .map(|offset| hex_number(offset) as usize)
                .collect();
            (text(gadget, "hex").to_owned(), offsets)
        })
        .collect();
    assert_eq!(found, listed, "the manifest is the complete gadget set");
    assert_eq!(listed.len() as u64, number(&manifest, "unique_gadgets"));
    assert_eq!(
        listed.values().map(BTreeSet::len).sum::<usize>() as u64,
        number(&manifest, "gadget_sites")
    );

    // Offsets where a linear decode starts an instruction.
    let mut linear = BTreeSet::new();
    let mut at = 0;
    while at < bytes.len() {
        linear.insert(at);
        at += decode_one(&bytes, at).map_or(1, |instruction| instruction.len());
    }
    let unaligned: Vec<usize> = listed
        .values()
        .flatten()
        .copied()
        .filter(|offset| !linear.contains(offset))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let listed_unaligned: Vec<usize> = strings(&manifest, "unaligned_sites")
        .into_iter()
        .map(|offset| hex_number(offset) as usize)
        .collect();
    assert_eq!(unaligned, listed_unaligned, "unaligned sites");

    let mut by_filter: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut add = |filter: &str, hex: &str| {
        by_filter
            .entry(filter.to_owned())
            .or_default()
            .push(hex.to_owned());
    };
    for gadget in array(&manifest, "gadgets") {
        let hex = text(gadget, "hex");
        let raw = hex_bytes(hex);
        for offset in strings(gadget, "offsets") {
            let offset = hex_number(offset) as usize;
            assert_eq!(&bytes[offset..offset + raw.len()], raw.as_slice(), "{hex}");
        }
        let instructions = decode_all(&raw, 0);
        assert_eq!(
            instructions.iter().map(Instruction::len).sum::<usize>(),
            raw.len(),
            "{hex}"
        );
        let texts: Vec<String> = instructions.iter().map(intel).collect();
        assert_eq!(texts, strings(gadget, "instructions"), "{hex}");
        let ender = ender_kind(instructions.last().unwrap()).unwrap();
        assert_eq!(ender, text(gadget, "ender"), "{hex}");
        let effects = gadget_effects(&instructions);
        let sets: Vec<&str> = effects.sets.iter().map(String::as_str).collect();
        assert_eq!(sets, strings(gadget, "sets"), "{hex}: sets");
        assert_eq!(
            effects.writes_memory,
            flag(gadget, "writes_memory"),
            "{hex}"
        );
        assert_eq!(effects.pivot, flag(gadget, "pivot"), "{hex}: pivot");
        if !effects.pivot {
            assert!(effects.implicit_advance <= threshold, "{hex}: advance");
        }
        if effects.sets.contains("rdi") {
            add("sets(rdi)", hex);
        }
        if effects.writes_memory {
            add("writes_memory", hex);
        }
        if effects.pivot {
            add("pivot", hex);
        }
        if effects.sets.iter().all(|register| register == "rax") {
            add("clobbers_only({rax})", hex);
        }
        if !raw.contains(&0x00) {
            add("bad_bytes({0x00})", hex);
        }
        add(&format!("ender({ender})"), hex);
    }
    let filters = field(&manifest, "filters").as_object().unwrap();
    assert_eq!(
        filters.keys().cloned().collect::<BTreeSet<_>>(),
        by_filter.keys().cloned().collect::<BTreeSet<_>>()
    );
    for (filter, mut expected) in by_filter {
        expected.sort();
        let listed: Vec<String> = filters[&filter]
            .as_array()
            .unwrap()
            .iter()
            .map(|hex| hex.as_str().unwrap().to_owned())
            .collect();
        assert_eq!(listed, expected, "filter {filter}");
    }

    // The designed unaligned gadget sits inside a longer instruction that a
    // linear decode reaches first.
    let designed = field(&manifest, "designed_unaligned");
    let offset = hex_field(designed, "offset") as usize;
    let inside = field(designed, "inside");
    let outer_at = hex_field(inside, "offset") as usize;
    assert!(linear.contains(&outer_at) && !linear.contains(&offset));
    let outer = decode_one(&bytes, outer_at).unwrap();
    assert_eq!(intel(&outer), text(inside, "instruction"));
    assert!(outer_at < offset && offset < outer_at + outer.len());
    assert_eq!(listed[text(designed, "hex")], BTreeSet::from([offset]));
    // The cap sits below the gadget count, within section 4.15's budget.
    let cap = field(&manifest, "cap");
    assert!(number(cap, "gadgets_kept") < listed.len() as u64);
    assert_eq!(text(cap, "expected_diagnostic"), "GadgetCapReached");
    assert_eq!(number(cap, "default"), GADGETS_KEPT_DEFAULT);
    assert_eq!(number(cap, "maximum"), GADGETS_KEPT_MAXIMUM);
}

// ---- Advisories ---------------------------------------------------------------------------

/// A dotted numeric version, at most four parts of at most nine digits.
fn parse_version(raw: &str) -> Option<Vec<u64>> {
    let parts: Vec<&str> = raw.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    parts
        .iter()
        .map(|part| {
            (!part.is_empty() && part.len() <= 9 && part.bytes().all(|b| b.is_ascii_digit()))
                .then(|| part.parse().unwrap())
        })
        .collect::<Option<Vec<u64>>>()
        .map(|mut parts| {
            parts.resize(4, 0);
            parts
        })
}

/// One validated advisory row.
struct AdvisoryRow {
    id: String,
    library: String,
    purl_prefix: Option<String>,
    ranges: Vec<(Vec<u64>, Vec<u64>)>,
}

/// The manifest's validation rules for an `aletheia-advisories` v1 row.
fn validate_row(row: &Value, required: &[&str]) -> Result<AdvisoryRow, String> {
    let object = row.as_object().ok_or("row is not an object")?;
    for key in required {
        if !object.contains_key(*key) {
            return Err(format!("missing {key}"));
        }
    }
    let string = |key: &str| {
        object[key]
            .as_str()
            .map(str::to_owned)
            .ok_or(format!("{key} is not a string"))
    };
    let id = string("id")?;
    let library = string("library")?;
    for key in ["summary", "source", "source_license", "retrieved"] {
        string(key)?;
    }
    if !object["aliases"].is_array() {
        return Err("aliases is not an array".into());
    }
    let purl_prefix = match object.get("purl_prefix") {
        None => None,
        Some(value) => Some(
            value
                .as_str()
                .ok_or("purl_prefix is not a string")?
                .to_owned(),
        ),
    };
    let ranges = object["ranges"]
        .as_array()
        .ok_or("ranges is not an array")?;
    let mut parsed = Vec::new();
    for range in ranges {
        let bound = |key: &str| {
            range
                .get(key)
                .and_then(Value::as_str)
                .and_then(parse_version)
                .ok_or(format!("{key} is not a version"))
        };
        let (introduced, fixed) = (bound("introduced")?, bound("fixed")?);
        if fixed <= introduced {
            return Err("fixed is not after introduced".into());
        }
        parsed.push((introduced, fixed));
    }
    Ok(AdvisoryRow {
        id,
        library,
        purl_prefix,
        ranges: parsed,
    })
}

/// Matching by library name or purl prefix and `introduced <= v < fixed`.
fn advisory_matches(record: &Value, rows: &[AdvisoryRow]) -> Option<Vec<String>> {
    let version = match field(record, "version") {
        Value::Null => return None,
        claim => parse_version(text(claim, "text")).expect("a component version"),
    };
    let library = text(record, "library");
    let purl = record.get("purl").and_then(Value::as_str);
    let mut ids: Vec<String> = rows
        .iter()
        .filter(|row| {
            row.library == library
                || row.purl_prefix.as_deref().is_some_and(|prefix| {
                    purl.and_then(|purl| purl.strip_prefix(prefix))
                        .is_some_and(|rest| rest.is_empty() || rest.starts_with('@'))
                })
        })
        .filter(|row| {
            row.ranges
                .iter()
                .any(|(introduced, fixed)| *introduced <= version && version < *fixed)
        })
        .map(|row| row.id.clone())
        .collect();
    ids.sort();
    Some(ids)
}

#[test]
fn advisory_rows_are_fictitious_and_match_the_manifest() {
    let manifest = manifest("advisories");
    let database = field(&manifest, "database");
    assert_eq!(text(database, "format"), "aletheia-advisories");
    assert_eq!(number(database, "format_version"), 1);
    let required = strings(database, "required_fields");
    let optional = strings(database, "optional_fields");
    let text_file = source_text(text(database, "file"));
    let mut rows = Vec::new();
    for (index, line) in text_file.lines().take(MAX_ADVISORY_ROWS).enumerate() {
        let value: Value = serde_json::from_str(line)
            .unwrap_or_else(|error| panic!("row {index} is not JSON: {error}"));
        let object = value.as_object().unwrap();
        for key in object.keys() {
            assert!(
                required.contains(&key.as_str()) || optional.contains(&key.as_str()),
                "row {index}: unknown field {key}"
            );
        }
        let row = validate_row(&value, &required)
            .unwrap_or_else(|reason| panic!("row {index}: {reason}"));
        assert_eq!(
            row.id,
            format!("{}{:04}", text(database, "id_prefix"), index + 1),
            "ids are sequential"
        );
        assert!(row.library.starts_with("libfixture"), "{}", row.library);
        assert_eq!(object["source"], field(database, "source").clone());
        assert_eq!(
            object["source_license"],
            field(database, "source_license").clone()
        );
        assert_eq!(object["retrieved"], field(database, "retrieved").clone());
        let summary = object["summary"].as_str().unwrap();
        assert!(summary.starts_with("Fictitious"), "{summary}");
        assert!(summary.contains(text(database, "summary_must_contain")));
        if let Some(prefix) = &row.purl_prefix {
            assert!(prefix.starts_with("pkg:generic/aletheia-test/"), "{prefix}");
        }
        for alias in object["aliases"].as_array().unwrap() {
            assert!(alias.as_str().unwrap().starts_with("ALETHEIA-TEST-"));
        }
        rows.push(row);
    }
    assert_eq!(rows.len() as u64, number(database, "rows"));
    let cap = field(&manifest, "row_cap");
    assert_eq!(number(cap, "default"), ADVISORY_ROWS_DEFAULT);
    assert_eq!(number(cap, "maximum"), ADVISORY_ROWS_MAXIMUM);
    assert_eq!(text(&manifest, "match_label"), "heuristic");

    let mut pairs = BTreeSet::new();
    let mut diagnostics = 0;
    for component in array(&manifest, "components") {
        let name = text(component, "name");
        let record = field(component, "record");
        assert!(!array(record, "evidence").is_empty(), "{name}: evidence");
        let expected: Vec<String> = strings(component, "matches")
            .into_iter()
            .map(str::to_owned)
            .collect();
        match advisory_matches(record, &rows) {
            Some(ids) => {
                assert_eq!(ids, expected, "{name}");
                assert!(component.get("expected_diagnostic").is_none(), "{name}");
                let version = text(field(record, "version"), "text");
                pairs.insert((
                    text(record, "library").to_owned(),
                    parse_version(version).unwrap(),
                    version.to_owned(),
                ));
            }
            None => {
                assert!(expected.is_empty(), "{name}");
                assert_eq!(
                    text(component, "expected_diagnostic"),
                    "AdvisoryVersionUnknown"
                );
                diagnostics += 1;
            }
        }
    }
    assert_eq!(diagnostics, 1, "one record has no version");
    let request = field(&manifest, "request");
    let built: Vec<(String, String)> = pairs
        .into_iter()
        .map(|(library, _, version)| (library, version))
        .collect();
    let listed: Vec<(String, String)> = array(request, "pairs")
        .iter()
        .map(|pair| {
            assert_eq!(
                pair.as_object().unwrap().len(),
                2,
                "only library and version"
            );
            (
                text(pair, "library").to_owned(),
                text(pair, "version").to_owned(),
            )
        })
        .collect();
    assert_eq!(built, listed, "request pairs");
    assert_eq!(strings(request, "fields"), ["library", "version"]);

    // OSV import: SEMVER ranges convert, GIT ranges are unsupported.
    let osv = field(&manifest, "osv_sample");
    let document = field(osv, "document");
    let mut converted = Vec::new();
    let mut osv_diagnostics = Vec::new();
    for affected in array(document, "affected") {
        let library = text(field(affected, "package"), "name");
        for range in array(affected, "ranges") {
            match text(range, "type") {
                "SEMVER" | "ECOSYSTEM" => {
                    let events = array(range, "events");
                    let mut introduced = None;
                    for event in events {
                        if let Some(value) = event.get("introduced") {
                            introduced = Some(value.as_str().unwrap().to_owned());
                        } else if let Some(fixed) = event.get("fixed") {
                            let start = introduced.take().expect("introduced before fixed");
                            converted.push(serde_json::json!({
                                "introduced": start,
                                "fixed": fixed.as_str().unwrap(),
                            }));
                        }
                    }
                    assert_eq!(library, text(field(osv, "converted"), "library"));
                }
                "GIT" => osv_diagnostics.push("AdvisoryRangeUnsupported"),
                other => panic!("unexpected OSV range type {other}"),
            }
        }
    }
    let expected_conversion = field(osv, "converted");
    assert_eq!(text(document, "id"), text(expected_conversion, "id"));
    assert!(text(document, "summary").contains("not a real vulnerability"));
    assert_eq!(
        &Value::Array(converted.clone()),
        field(expected_conversion, "ranges")
    );
    assert_eq!(osv_diagnostics, strings(osv, "expected_diagnostics"));
    let osv_row = AdvisoryRow {
        id: text(expected_conversion, "id").to_owned(),
        library: text(expected_conversion, "library").to_owned(),
        purl_prefix: None,
        ranges: converted
            .iter()
            .map(|range| {
                (
                    parse_version(text(range, "introduced")).unwrap(),
                    parse_version(text(range, "fixed")).unwrap(),
                )
            })
            .collect(),
    };
    for case in array(osv, "matches") {
        let record = serde_json::json!({
            "library": text(expected_conversion, "library"),
            "version": {"text": text(case, "version"), "exact": true},
            "purl": null,
        });
        let matched = advisory_matches(&record, std::slice::from_ref(&osv_row)).unwrap();
        assert_eq!(!matched.is_empty(), flag(case, "matches"), "{case}");
    }

    // Each malformed row is rejected for its stated reason.
    for case in array(&manifest, "malformed_rows") {
        let reason = validate_row(field(case, "row"), &required)
            .err()
            .unwrap_or_else(|| panic!("{} was accepted", text(case, "name")));
        assert_eq!(reason, text(case, "reason"), "{}", text(case, "name"));
    }
}

#[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
mod builds {
    //! The ignored, MSVC-gated half: build each fixture, read the images, and
    //! compare them with the manifests.

    use super::{
        BUILDS, array, byte_stores, corpus, decode_all, effective_displacement, field, fixture_dir,
        flag, is_pointer_load, last_definition, loaded_through, manifest, msvc, number, strings,
        text, variable_address_registers,
    };
    use aletheia_core::analysis::AnalysisSnapshot;
    use aletheia_core::cancellation::Cancellation;
    use aletheia_core::debug_types::PublicSymbols;
    use aletheia_core::pe::metadata::{ImportSymbol, Report};
    use aletheia_core::pe::{self, PeInfo};
    use aletheia_core::surface::kernel::layout;
    use aletheia_core::surface::target;
    use iced_x86::{Instruction, InstructionInfoFactory, Mnemonic, OpKind, Register};
    use serde_json::Value;
    use std::collections::{BTreeMap, BTreeSet};
    use std::env;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output, Stdio};

    const MSVC_X64_LIB: &str = "the MSVC x64 librarian (lib.exe beside cl.exe)";
    const SDK_LIBRARIES: &str =
        "the Windows SDK x64 and x86 UCRT and um import libraries (Windows Kits 10 Lib/<version>)";
    const DRIVER_LINK: &str = "a working `link /DRIVER /SUBSYSTEM:NATIVE` against an import library from ntoskrnl_subset.def";
    /// Lines of tool output searched for a version banner.
    const MAX_BANNER_LINES: usize = 8;
    /// Windows Kits `Lib` entries examined, at most.
    const MAX_KIT_VERSIONS: usize = 256;
    /// Debug directory entries read, at most.
    const MAX_DEBUG_ENTRIES: usize = 64;
    /// `IMAGE_DEBUG_DIRECTORY` size.
    const DEBUG_ENTRY_BYTES: usize = 28;
    const IMAGE_SUBSYSTEM_NATIVE: u16 = 1;
    const IMAGE_DLLCHARACTERISTICS_WDM_DRIVER: u16 = 0x2000;
    const IMAGE_DIRECTORY_ENTRY_SECURITY: u8 = 4;
    const IMAGE_DIRECTORY_ENTRY_DEBUG: u8 = 6;
    const IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG: u8 = 10;

    struct Tools {
        cl: PathBuf,
        link: PathBuf,
    }

    /// `cl` and the `link` beside it, or `None` after a `NOT RUN` line.
    #[track_caller]
    fn tools() -> Option<Tools> {
        let cl = corpus::require_found(msvc::MSVC_X64_CL, msvc::msvc_x64_cl())?;
        let link = corpus::require_found(msvc::MSVC_X64_LINK, sibling(&cl, "link.exe"))?;
        Some(Tools { cl, link })
    }

    fn sibling(cl: &Path, name: &str) -> Option<PathBuf> {
        let path = cl.with_file_name(name);
        path.is_file().then_some(path)
    }

    /// The first banner line containing "Version" that `tool` prints when run
    /// with no arguments.
    fn tool_version(tool: &Path) -> String {
        let output = Command::new(tool)
            .env_remove("CL")
            .env_remove("_CL_")
            .env_remove("LINK")
            .env_remove("_LINK_")
            .stdin(Stdio::null())
            .output()
            .unwrap_or_else(|error| panic!("{} could not start: {error}", tool.display()));
        let banner = [&output.stdout, &output.stderr]
            .into_iter()
            .flat_map(|stream| {
                String::from_utf8_lossy(stream)
                    .lines()
                    .take(MAX_BANNER_LINES)
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            })
            .find(|line| line.contains("Version"));
        banner.map_or_else(
            || format!("{}: no version banner", tool.display()),
            |line| line.trim().to_owned(),
        )
    }

    fn record_versions(fixture: &str, tools: &[&Path]) {
        for tool in tools {
            println!("{fixture} tool version: {}", tool_version(tool));
        }
    }

    fn describe(command: &Command, output: &Output) -> String {
        format!(
            "{command:?} exited {}\n{}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    }

    /// Runs `command` and panics, with its output, unless it succeeds.
    fn run(command: &mut Command) -> Output {
        let output = command
            .stdin(Stdio::null())
            .output()
            .unwrap_or_else(|error| panic!("{command:?} could not start: {error}"));
        assert!(output.status.success(), "{}", describe(command, &output));
        output
    }

    /// Runs a link whose route T20 treats as unverified: on failure the
    /// linker output is printed and the test reports `NOT RUN` (or fails
    /// under `ALETHEIA_REQUIRE_TOOLCHAIN`).
    #[track_caller]
    fn link_route(command: &mut Command, route: &str) -> Option<()> {
        let output = command
            .stdin(Stdio::null())
            .output()
            .unwrap_or_else(|error| panic!("{command:?} could not start: {error}"));
        if output.status.success() {
            return Some(());
        }
        eprintln!("linker output for {route}:\n{}", describe(command, &output));
        corpus::require_found(route, None);
        None
    }

    fn tool(program: &Path, directory: &Path) -> Command {
        let mut command = Command::new(program);
        command
            .current_dir(directory)
            .env_remove("CL")
            .env_remove("_CL_")
            .env_remove("LINK")
            .env_remove("_LINK_");
        command
    }

    /// The highest Windows Kits 10 `Lib/<version>` with UCRT and um import
    /// libraries for both x64 and x86.
    fn sdk_libraries() -> Option<PathBuf> {
        let program_files = env::var_os("ProgramFiles(x86)")?;
        let root = Path::new(&program_files).join("Windows Kits/10/Lib");
        fs::read_dir(root)
            .ok()?
            .take(MAX_KIT_VERSIONS)
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| {
                ["x64", "x86"].iter().all(|target| {
                    path.join(format!("um/{target}/kernel32.lib")).is_file()
                        && path.join(format!("ucrt/{target}/ucrt.lib")).is_file()
                })
            })
            .max()
    }

    /// `/LIBPATH` arguments for a CRT link: MSVC's `lib/<target>` beside
    /// `cl` and the SDK's `ucrt` and `um` directories.
    fn crt_library_paths(cl: &Path, sdk: &Path, target: &str) -> Vec<String> {
        let toolset = cl.ancestors().nth(4).expect("MSVC toolset root");
        [
            toolset.join("lib").join(target),
            sdk.join("ucrt").join(target),
            sdk.join("um").join(target),
        ]
        .iter()
        .map(|path| format!("/LIBPATH:{}", path.display()))
        .collect()
    }

    /// Data (non-function) public symbols of a PDB, by name.
    fn data_publics(pdb_bytes: &[u8]) -> BTreeMap<String, u32> {
        use pdb::{FallibleIterator, PDB, SymbolData};

        let mut pdb = PDB::open(std::io::Cursor::new(pdb_bytes)).unwrap();
        let map = pdb.address_map().unwrap();
        let globals = pdb.global_symbols().unwrap();
        let mut symbols = globals.iter();
        let mut found = BTreeMap::new();
        while let Some(symbol) = symbols.next().unwrap() {
            let Ok(SymbolData::Public(public)) = symbol.parse() else {
                continue;
            };
            if public.function {
                continue;
            }
            if let Some(rva) = public.offset.to_rva(&map) {
                found.insert(public.name.to_string().into_owned(), rva.0);
            }
        }
        found
    }

    /// One built image, read back with the crate's parsers.
    struct Image {
        build: String,
        raw: Vec<u8>,
        pe: PeInfo,
        metadata: Report,
        publics: PublicSymbols,
        data: BTreeMap<String, u32>,
    }

    impl Image {
        fn read(path: &Path, build: String, machine: u16) -> Self {
            let raw = fs::read(path).unwrap();
            let pdb = fs::read(path.with_extension("pdb")).unwrap();
            let snapshot = AnalysisSnapshot::from_bytes(raw.clone());
            let metadata = snapshot.pe_metadata(Cancellation::NEVER).unwrap();
            let publics = snapshot
                .pdb_public_symbols(&pdb, Cancellation::NEVER)
                .unwrap();
            let pe = pe::parse_bytes(&raw);
            assert!(pe.ok, "{build}: {:?}", pe.error);
            assert_eq!(pe.machine, machine, "{build}: machine");
            Self {
                build,
                raw,
                pe,
                metadata,
                publics,
                data: data_publics(&pdb),
            }
        }

        /// The one RVA whose PDB publics include `name`, in executable code.
        fn function(&self, name: &str) -> u32 {
            let rvas: Vec<u32> = self
                .publics
                .functions
                .iter()
                .filter(|function| function.symbols.iter().any(|symbol| symbol.name == name))
                .map(|function| function.rva)
                .collect();
            assert_eq!(
                rvas.len(),
                1,
                "{}: PDB publics for {name}: {rvas:x?}",
                self.build
            );
            let rva = rvas[0];
            assert!(
                self.pe
                    .sections
                    .iter()
                    .any(|section| section.executable && section.contains_rva(rva)),
                "{}: {name} at {rva:#x} is not in code",
                self.build
            );
            rva
        }

        /// The bytes of `name` up to the next public function or the end of
        /// its section.
        fn function_bytes(&self, name: &str) -> (u32, &[u8]) {
            let rva = self.function(name);
            let section = self
                .pe
                .sections
                .iter()
                .find(|section| section.contains_rva(rva))
                .unwrap();
            let section_end = section.vaddr + section.vsize.min(section.raw_size);
            let end = self
                .publics
                .functions
                .iter()
                .map(|function| function.rva)
                .filter(|&next| next > rva)
                .min()
                .unwrap_or(section_end)
                .min(section_end);
            let start = self.offset(rva).unwrap();
            (rva, &self.raw[start..start + (end - rva) as usize])
        }

        /// The instructions of `name`, decoded with RVAs as addresses, up to
        /// the next public function or the first byte that does not decode.
        fn instructions(&self, name: &str) -> Vec<Instruction> {
            let (rva, bytes) = self.function_bytes(name);
            decode_all(bytes, u64::from(rva))
        }

        fn offset(&self, rva: u32) -> Option<usize> {
            self.pe.sections.iter().find_map(|section| {
                let delta = rva.checked_sub(section.vaddr)?;
                (delta < section.raw_size.min(section.vsize))
                    .then(|| (section.raw_ptr + delta) as usize)
            })
        }

        fn u16_at(&self, offset: usize) -> u16 {
            u16::from_le_bytes(self.raw[offset..offset + 2].try_into().unwrap())
        }

        fn u32_at(&self, offset: usize) -> u32 {
            u32::from_le_bytes(self.raw[offset..offset + 4].try_into().unwrap())
        }

        /// File-header `Characteristics`, and `Subsystem` and
        /// `DllCharacteristics` from the optional header.
        fn header_fields(&self) -> (u16, u16, u16) {
            let header = self.u32_at(0x3c) as usize;
            let optional = header + 24;
            (
                self.u16_at(header + 4 + 18),
                self.u16_at(optional + 68),
                self.u16_at(optional + 70),
            )
        }

        /// The address and size of data directory `index`.
        fn directory(&self, index: u8) -> Option<(u32, usize)> {
            self.metadata
                .directories
                .iter()
                .find(|directory| directory.index == index && directory.size != 0)
                .map(|directory| (directory.address, directory.size))
        }

        /// Whether a type-20 debug entry has `IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT`.
        fn cet_compat(&self) -> bool {
            let Some((rva, size)) = self.directory(IMAGE_DIRECTORY_ENTRY_DEBUG) else {
                return false;
            };
            let start = self.offset(rva).unwrap();
            let count = (size / DEBUG_ENTRY_BYTES).min(MAX_DEBUG_ENTRIES);
            (0..count).any(|index| {
                let entry = start + index * DEBUG_ENTRY_BYTES;
                let kind = self.u32_at(entry + 12);
                let data_size = self.u32_at(entry + 16);
                let data = self.u32_at(entry + 24) as usize;
                kind == 20 && data_size >= 4 && self.u32_at(data) & 0x1 != 0
            })
        }

        /// The import table as `dll -> names`, DLL names lower-cased.
        fn imports(&self) -> BTreeMap<String, BTreeSet<String>> {
            let mut table = BTreeMap::new();
            if let Some(fingerprint) = &self.metadata.import_fingerprint {
                for module in &fingerprint.modules {
                    let names: &mut BTreeSet<String> = table
                        .entry(module.library.to_ascii_lowercase())
                        .or_default();
                    for entry in &module.entries {
                        match &entry.symbol {
                            ImportSymbol::Name { text, .. } => {
                                names.insert(text.clone());
                            }
                            other => panic!("{}: unexpected import {other:?}", self.build),
                        }
                    }
                }
            }
            table
        }

        /// The IAT slot RVA of an imported name.
        fn import_slot(&self, name: &str) -> u32 {
            let fingerprint = self.metadata.import_fingerprint.as_ref().expect("imports");
            fingerprint
                .modules
                .iter()
                .flat_map(|module| &module.entries)
                .find(|entry| matches!(&entry.symbol, ImportSymbol::Name { text, .. } if text == name))
                .and_then(|entry| entry.slot_rva)
                .unwrap_or_else(|| panic!("{}: no IAT slot for {name}", self.build))
        }

        /// Whether `name` calls through the IAT slot `slot` (`call qword ptr
        /// [rip + rel32]`).
        fn calls_slot(&self, name: &str, slot: u32) -> bool {
            self.instructions(name).iter().any(|instruction| {
                matches!(instruction.mnemonic(), Mnemonic::Call | Mnemonic::Jmp)
                    && instruction.is_ip_rel_memory_operand()
                    && instruction.ip_rel_memory_address() == u64::from(slot)
            })
        }

        /// The RVAs `name` references RIP-relatively.
        fn rip_targets(&self, name: &str) -> BTreeSet<u64> {
            self.instructions(name)
                .iter()
                .filter(|instruction| instruction.is_ip_rel_memory_operand())
                .map(Instruction::ip_rel_memory_address)
                .collect()
        }

        fn named_exports(&self) -> BTreeMap<String, u32> {
            let exports = self.metadata.exports.as_ref().expect("an export table");
            exports
                .entries
                .iter()
                .flat_map(|export| {
                    export
                        .names
                        .iter()
                        .map(move |name| (name.text.clone(), export.target_rva))
                })
                .collect()
        }

        /// Offsets of `text` as a NUL-terminated UTF-16LE string outside code.
        fn wide_strings(&self, text: &str) -> usize {
            let mut needle: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
            needle.extend([0, 0]);
            self.raw
                .windows(needle.len())
                .enumerate()
                .filter(|(offset, window)| {
                    *window == needle.as_slice()
                        && self.pe.sections.iter().any(|section| {
                            !section.executable
                                && (*offset as u32)
                                    .checked_sub(section.raw_ptr)
                                    .is_some_and(|delta| delta < section.raw_size)
                        })
                })
                .count()
        }

        fn check_functions(&self, names: &[&str]) {
            for name in names {
                self.function(name);
            }
        }

        fn check_exports(&self, names: &[&str]) {
            let expected: BTreeMap<String, u32> = names
                .iter()
                .map(|name| ((*name).to_owned(), self.function(name)))
                .collect();
            assert_eq!(self.named_exports(), expected, "{}: exports", self.build);
        }

        fn check_target_kind(&self, expected: &Value) {
            let (classification, diagnostics) =
                target::classify(&self.raw, &self.pe, &self.metadata);
            assert_eq!(
                serde_json::to_value(classification.kind).unwrap(),
                *expected,
                "{}: target kind ({diagnostics:?})",
                self.build
            );
        }
    }

    fn import_table(value: &Value) -> BTreeMap<String, BTreeSet<String>> {
        value
            .as_object()
            .unwrap()
            .iter()
            .map(|(dll, names)| {
                let names = names
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|name| name.as_str().unwrap().to_owned())
                    .collect();
                (dll.clone(), names)
            })
            .collect()
    }

    /// Builds `source` with `msvc::build_fixture` at both optimization
    /// levels and reads each DLL back, or `None` when the linker is absent.
    fn build_dlls(tools: &Tools, source: &str, directory: &Path) -> Option<Vec<Image>> {
        let source = fixture_dir().join(source);
        let mut images = Vec::new();
        for optimization in BUILDS {
            let out = directory.join(&optimization[1..]);
            fs::create_dir(&out).unwrap();
            let dll = msvc::build_fixture(&tools.cl, &source, &out, optimization, true, &[], &[])?;
            images.push(Image::read(
                &dll,
                format!(
                    "{} {optimization}",
                    source.file_name().unwrap().to_string_lossy()
                ),
                0x8664,
            ));
        }
        Some(images)
    }

    // ---- Crash triage ----------------------------------------------------------------

    #[test]
    #[ignore = "requires MSVC x64 (cl.exe and link.exe); builds a DLL that is never loaded"]
    fn crash_oob_fixture_matches_its_manifest() {
        let Some(tools) = tools() else {
            return;
        };
        record_versions("crash_oob.c", &[&tools.cl, &tools.link]);
        let manifest = manifest("crash");
        let scratch = msvc::new_scratch();
        let Some(images) = build_dlls(&tools, "crash_oob.c", &scratch) else {
            corpus::require_found(msvc::MSVC_X64_LINK, None);
            return;
        };
        let mut factory = InstructionInfoFactory::new();
        for image in &images {
            let build = image.build.clone();
            assert_eq!(image.pe.entry_rva, 0, "{build}: no entry point");
            assert!(image.imports().is_empty(), "{build}: no imports");
            image.check_functions(&strings(&manifest, "functions"));
            image.check_exports(&strings(&manifest, "exports"));
            image.check_target_kind(field(&manifest, "target_kind"));
            for site in array(&manifest, "fault_sites") {
                let name = text(site, "function");
                let instructions = image.instructions(name);
                let end = instructions
                    .iter()
                    .position(|instruction| instruction.mnemonic() == Mnemonic::Ret)
                    .map_or(instructions.len(), |index| index + 1);
                let instructions = &instructions[..end];
                let stores = byte_stores(instructions);
                assert_eq!(stores.len(), 1, "{build}: {name} has one byte store");
                let store = &instructions[stores[0]];
                let info = factory.info(store);
                assert_eq!(
                    info.used_memory()
                        .iter()
                        .find(|memory| super::writes(memory.access()))
                        .map(|memory| memory.memory_size().size()),
                    Some(number(site, "size") as usize),
                    "{build}: {name} store size"
                );
                // A constant index (MSVC /Od's `imul rax, rax, 0` for
                // target[0]) does not make the address indexed.
                let registers = variable_address_registers(instructions, stores[0]);
                let indexed = registers.len() == 2;
                assert_eq!(indexed, flag(site, "indexed"), "{build}: {name}");
                let offset = number(field(site, "address_load"), "offset");
                let loaded = registers.iter().any(|register| {
                    last_definition(instructions, stores[0], register.full_register())
                        .is_some_and(|index| is_pointer_load(&instructions[index], offset))
                });
                assert!(
                    loaded,
                    "{build}: {name}: the address comes from [reg + {offset}]"
                );
                println!(
                    "{build}: {name} faults at {:#x} ({})",
                    store.ip(),
                    super::intel(store)
                );
            }
            for caller in array(&manifest, "callers") {
                let name = text(caller, "function");
                let instructions = image.instructions(name);
                for callee in strings(caller, "calls") {
                    let target = u64::from(image.function(callee));
                    let reached = |mnemonic| {
                        instructions.iter().any(|instruction| {
                            instruction.mnemonic() == mnemonic
                                && instruction.op0_kind() == OpKind::NearBranch64
                                && instruction.near_branch_target() == target
                        })
                    };
                    assert!(reached(Mnemonic::Call), "{build}: {name} calls {callee}");
                    assert_eq!(
                        reached(Mnemonic::Jmp),
                        flag(caller, "tail_calls"),
                        "{build}: {name} tail-calls {callee}"
                    );
                }
            }
        }
    }

    #[test]
    #[ignore = "requires MSVC x64 (cl.exe, link.exe, and lib.exe); builds a driver that is never loaded"]
    fn driver_bug_fixture_matches_its_manifest() {
        let Some(tools) = tools() else {
            return;
        };
        let Some(lib) = corpus::require_found(MSVC_X64_LIB, sibling(&tools.cl, "lib.exe")) else {
            return;
        };
        record_versions("driver_bug.c", &[&tools.cl, &tools.link, &lib]);
        let manifest = manifest("crash");
        let kernel = field(&manifest, "kernel");
        let build = field(kernel, "build");
        let import_library = field(build, "import_library");
        let scratch = msvc::new_scratch();
        let fixtures = fixture_dir();
        let include = format!("/I{}", fixtures.display());
        run(tool(&lib, &scratch)
            .arg("/NOLOGO")
            .args(strings(import_library, "librarian_flags"))
            .arg(format!(
                "/DEF:{}",
                fixtures.join(text(import_library, "definition")).display()
            ))
            .arg("/OUT:ntoskrnl_subset.lib"));
        let library = scratch.join("ntoskrnl_subset.lib");
        let expected_imports = import_table(field(kernel, "imports"));
        let planted = field(kernel, "planted_bug");
        let type3 = u64::from(layout::IOCTL_TYPE3_INPUT_BUFFER.offset);
        assert_eq!(type3, number(planted, "stack_location_offset"));
        let mut factory = InstructionInfoFactory::new();
        for optimization in strings(kernel, "builds") {
            let directory = scratch.join(&optimization[1..]);
            fs::create_dir(&directory).unwrap();
            run(tool(&tools.cl, &directory)
                .args(["/nologo", "/c", optimization])
                .args(strings(build, "compiler_flags"))
                .arg(&include)
                .arg("/Fodriver_bug.obj")
                .arg(fixtures.join(text(kernel, "source"))));
            let linked = link_route(
                tool(&tools.link, &directory)
                    .arg("/NOLOGO")
                    .args(strings(build, "linker_flags"))
                    .args([
                        "/MACHINE:X64",
                        "/INCREMENTAL:NO",
                        "/OUT:driver_bug.sys",
                        "/PDB:driver_bug.pdb",
                    ])
                    .arg("driver_bug.obj")
                    .arg(&library),
                DRIVER_LINK,
            );
            if linked.is_none() {
                return;
            }
            let image = Image::read(
                &directory.join("driver_bug.sys"),
                format!("driver_bug.c {optimization}"),
                0x8664,
            );
            let name = image.build.clone();
            let (_, subsystem, characteristics) = image.header_fields();
            assert_eq!(subsystem, IMAGE_SUBSYSTEM_NATIVE, "{name}");
            assert_eq!(
                characteristics & IMAGE_DLLCHARACTERISTICS_WDM_DRIVER != 0,
                flag(field(kernel, "image"), "wdm_bit"),
                "{name}: WDM bit"
            );
            assert!(!image.pe.is_dll, "{name}: a driver is not a DLL");
            image.check_target_kind(field(kernel, "target_kind"));
            assert_eq!(image.imports(), expected_imports, "{name}: imports");
            image.check_functions(&strings(kernel, "functions"));
            assert_eq!(
                image.pe.entry_rva,
                image.function(text(kernel, "entry")),
                "{name}: entry"
            );
            let device = field(kernel, "device");
            for value in [
                text(device, "name"),
                text(field(kernel, "symbolic_link"), "name"),
            ] {
                assert_eq!(image.wide_strings(value), 1, "{name}: UTF-16 {value:?}");
            }

            // DriverEntry loads each routine's address and stores into its
            // DRIVER_OBJECT slot.
            let entry = text(kernel, "entry");
            let loads = image.rip_targets(entry);
            let entry_code = image.instructions(entry);
            for row in array(kernel, "dispatch") {
                let routine = u64::from(image.function(text(row, "function")));
                assert!(loads.contains(&routine), "{name}: {row}");
                let offset = number(row, "offset");
                assert!(
                    entry_code.iter().enumerate().any(|(at, instruction)| {
                        instruction.mnemonic() == Mnemonic::Mov
                            && instruction.op0_kind() == OpKind::Memory
                            && effective_displacement(&entry_code, at) == Some(offset)
                            && !matches!(
                                instruction.memory_base(),
                                Register::RSP | Register::RIP | Register::None
                            )
                    }),
                    "{name}: no store to DRIVER_OBJECT + {offset:#x}"
                );
            }
            // IoCreateDevice's fifth argument, DeviceCharacteristics, is
            // FILE_DEVICE_SECURE_OPEN at [rsp + 0x20].
            let characteristics = number(device, "characteristics");
            assert!(
                entry_code.iter().any(|instruction| {
                    instruction.mnemonic() == Mnemonic::Mov
                        && instruction.op0_kind() == OpKind::Memory
                        && instruction.memory_base() == Register::RSP
                        && instruction.memory_displacement64() == 0x20
                        && instruction.op_count() == 2
                        && matches!(
                            instruction.op1_kind(),
                            OpKind::Immediate32 | OpKind::Immediate32to64
                        )
                        && instruction.immediate(1) == characteristics
                }),
                "{name}: DeviceCharacteristics {characteristics:#x} at [rsp+20h]"
            );

            // The planted bug: a 4-byte read through Type3InputBuffer with no
            // probe; the probed handler calls ProbeForRead.
            let probe_read = image.import_slot("ProbeForRead");
            for ioctl in array(kernel, "ioctls") {
                let handler = text(ioctl, "handler");
                let probes = image.calls_slot(handler, probe_read);
                assert_eq!(
                    probes,
                    !ioctl["probe"].is_null(),
                    "{name}: {handler} probe call"
                );
                let code = image.instructions(handler);
                let reads_type3 = code.iter().enumerate().any(|(index, instruction)| {
                    let info = factory.info(instruction);
                    let read = info.used_memory().iter().any(|memory| {
                        memory.memory_size().size() as u64 == number(planted, "size")
                            && memory.index() == Register::None
                            && !matches!(memory.base(), Register::RSP | Register::RIP)
                    }) && instruction.mnemonic() == Mnemonic::Mov
                        && instruction.op1_kind() == OpKind::Memory;
                    read && loaded_through(&code, index, instruction.memory_base(), type3)
                });
                assert_eq!(
                    reads_type3,
                    ioctl["method_name"] == "METHOD_NEITHER",
                    "{name}: {handler} reads through Type3InputBuffer"
                );
                if flag(ioctl, "planted_bug") {
                    assert!(!probes, "{name}: the planted handler probes");
                }
            }
            println!(
                "{name}: entry {:#x}, planted read in {} at {:#x}",
                image.pe.entry_rva,
                text(planted, "handler"),
                image.function(text(planted, "handler"))
            );
        }
    }

    // ---- Fuzzing ---------------------------------------------------------------------

    #[test]
    #[ignore = "requires MSVC x64 (cl.exe and link.exe); builds a DLL that is never loaded"]
    fn fuzz_target_fixture_matches_its_manifest() {
        let Some(tools) = tools() else {
            return;
        };
        record_versions("fuzz_target.c", &[&tools.cl, &tools.link]);
        let manifest = manifest("fuzz");
        let scratch = msvc::new_scratch();
        let Some(images) = build_dlls(&tools, "fuzz_target.c", &scratch) else {
            corpus::require_found(msvc::MSVC_X64_LINK, None);
            return;
        };
        let target = field(&manifest, "target");
        let planted = field(&manifest, "planted_bug");
        for image in &images {
            let build = image.build.clone();
            assert_eq!(image.pe.entry_rva, 0, "{build}: no entry point");
            assert!(image.imports().is_empty(), "{build}: no imports");
            image.check_exports(&strings(&manifest, "exports"));
            image.check_target_kind(field(&manifest, "target_kind"));
            // The helpers have external linkage, so they stay functions
            // even where /O2 inlines their calls.
            image.check_functions(&strings(&manifest, "functions"));
            for global in strings(&manifest, "globals") {
                assert!(image.data.contains_key(global), "{build}: {global}");
            }
            // The planted terminator: a one-byte store of zero through `out`.
            let code = image.instructions(text(planted, "function"));
            let terminator = byte_stores(&code).into_iter().any(|index| {
                let instruction = &code[index];
                instruction.op_count() == 2
                    && instruction.op1_kind() == OpKind::Immediate8
                    && instruction.immediate(1) == 0
            });
            assert!(terminator, "{build}: no `out[length] = 0` store");
            println!(
                "{build}: {} at {:#x}",
                text(target, "function"),
                image.function(text(target, "function"))
            );
        }
    }

    // ---- Hardening -------------------------------------------------------------------

    /// The facts the section 4.20 table reads, from one x64 image.
    fn x64_facts(image: &Image, cookie_function: &str) -> BTreeMap<String, bool> {
        let (file, _, dll) = image.header_fields();
        let config = image.metadata.load_config.as_ref();
        let cookie = config.and_then(|config| config.security_cookie_rva);
        let guard_flags = config.and_then(|config| config.guard_flags).unwrap_or(0);
        let functions = config
            .and_then(|config| config.guard_function_count)
            .unwrap_or(0);
        let cookie_in_function = cookie.is_some_and(|cookie| {
            image
                .rip_targets(cookie_function)
                .contains(&u64::from(cookie))
        });
        BTreeMap::from([
            ("dynamic_base".into(), dll & 0x40 != 0),
            ("high_entropy_va".into(), dll & 0x20 != 0),
            ("nx_compat".into(), dll & 0x100 != 0),
            ("guard_cf".into(), dll & 0x4000 != 0),
            ("cf_instrumented".into(), guard_flags & 0x100 != 0),
            ("cfg_functions".into(), functions > 0),
            ("cet_compat".into(), image.cet_compat()),
            ("security_cookie".into(), cookie.is_some()),
            ("cookie_in_function".into(), cookie_in_function),
            ("relocations".into(), !image.metadata.relocations.is_empty()),
            ("relocs_stripped".into(), file & 0x1 != 0),
            ("force_integrity".into(), dll & 0x80 != 0),
            ("appcontainer".into(), dll & 0x1000 != 0),
            ("no_seh".into(), dll & 0x400 != 0),
            (
                "certificate".into(),
                image.directory(IMAGE_DIRECTORY_ENTRY_SECURITY).is_some(),
            ),
            (
                "wx_sections".into(),
                image
                    .pe
                    .sections
                    .iter()
                    .any(|section| section.writable && section.executable),
            ),
        ])
    }

    fn expected_facts(variant: &Value) -> BTreeMap<String, bool> {
        field(variant, "facts")
            .as_object()
            .unwrap()
            .iter()
            .map(|(key, value)| (key.clone(), value.as_bool().unwrap()))
            .collect()
    }

    /// The RVAs in the CFG function table (4-byte RVAs, each followed by
    /// `GuardFlags >> 28` metadata bytes).
    fn cfg_table(image: &Image) -> BTreeSet<u32> {
        let config = image.metadata.load_config.as_ref().unwrap();
        let Some(span) = &config.guard_function_table else {
            return BTreeSet::new();
        };
        let stride = 4 + (config.guard_flags.unwrap_or(0) >> 28) as usize;
        (0..span.size / stride)
            .map(|index| image.u32_at(span.file_offset + index * stride))
            .collect()
    }

    /// Compiles and links `harden.c` for one variant with the dynamic CRT.
    #[allow(clippy::too_many_arguments)]
    fn build_harden(
        cl: &Path,
        link: &Path,
        manifest: &Value,
        variant: &Value,
        optimization: &str,
        directory: &Path,
        library_paths: &[String],
        machine: &str,
    ) -> PathBuf {
        let base = field(manifest, "build");
        run(tool(cl, directory)
            .args(["/nologo", "/c", optimization])
            .args(strings(base, "compiler_flags"))
            .args(strings(variant, "compiler_flags"))
            .arg("/Foharden.obj")
            .arg(fixture_dir().join(text(manifest, "source"))));
        run(tool(link, directory)
            .arg("/NOLOGO")
            .args(strings(base, "linker_flags"))
            .args(strings(variant, "linker_flags"))
            .arg(machine)
            .args(["/OUT:harden.dll", "/PDB:harden.pdb", "harden.obj"])
            .args(library_paths));
        directory.join("harden.dll")
    }

    #[test]
    #[ignore = "requires MSVC x64 and the Windows SDK libraries; builds DLLs that are never loaded"]
    fn harden_fixture_matches_its_manifest() {
        let Some(tools) = tools() else {
            return;
        };
        let Some(sdk) = corpus::require_found(SDK_LIBRARIES, sdk_libraries()) else {
            return;
        };
        record_versions("harden.c", &[&tools.cl, &tools.link]);
        let manifest = manifest("harden");
        let paths = crt_library_paths(&tools.cl, &sdk, "x64");
        let scratch = msvc::new_scratch();
        let cookie_function = text(&manifest, "cookie_function");
        for variant in array(&manifest, "variants") {
            let name = text(variant, "name");
            for optimization in BUILDS {
                let directory = scratch.join(format!("{name}-{}", &optimization[1..]));
                fs::create_dir(&directory).unwrap();
                let dll = build_harden(
                    &tools.cl,
                    &tools.link,
                    &manifest,
                    variant,
                    optimization,
                    &directory,
                    &paths,
                    "/MACHINE:X64",
                );
                let image = Image::read(&dll, format!("harden.c {name} {optimization}"), 0x8664);
                let build = image.build.clone();
                image.check_functions(&strings(&manifest, "functions"));
                image.check_exports(&strings(&manifest, "exports"));
                image.check_target_kind(field(&manifest, "target_kind"));
                assert_ne!(image.pe.entry_rva, 0, "{build}: the CRT entry");
                let facts = x64_facts(&image, cookie_function);
                assert_eq!(facts, expected_facts(variant), "{build}: facts");
                let statuses =
                    super::hardening_statuses(&serde_json::to_value(&facts).unwrap(), "x64");
                assert_eq!(
                    statuses,
                    super::status_map(field(variant, "statuses")),
                    "{build}: statuses"
                );
                if facts["cfg_functions"] {
                    let table = cfg_table(&image);
                    for target in strings(&manifest, "cfg_targets") {
                        assert!(
                            table.contains(&image.function(target)),
                            "{build}: {target} is not in the CFG function table"
                        );
                    }
                }
                println!(
                    "{build}: {}",
                    statuses
                        .iter()
                        .map(|(check, status)| format!("{check}={status}"))
                        .collect::<Vec<_>>()
                        .join(" ")
                );
            }
        }
    }

    #[test]
    #[ignore = "requires MSVC x86 and the Windows SDK libraries; builds DLLs that are never loaded"]
    fn harden_x86_safeseh_matches_its_manifest() {
        let Some(cl) = corpus::require_found(msvc::MSVC_X86_CL, msvc::msvc_x86_cl()) else {
            return;
        };
        let Some(link) = corpus::require_found(msvc::MSVC_X86_LINK, sibling(&cl, "link.exe"))
        else {
            return;
        };
        let Some(sdk) = corpus::require_found(SDK_LIBRARIES, sdk_libraries()) else {
            return;
        };
        record_versions("harden.c x86", &[&cl, &link]);
        let manifest = manifest("harden");
        let x86 = field(&manifest, "x86");
        let offsets = field(x86, "load_config_offsets");
        let paths = crt_library_paths(&cl, &sdk, "x86");
        let scratch = msvc::new_scratch();
        for variant in array(x86, "variants") {
            let name = text(variant, "name");
            for optimization in BUILDS {
                let directory = scratch.join(format!("{name}-{}", &optimization[1..]));
                fs::create_dir(&directory).unwrap();
                let dll = build_harden(
                    &cl,
                    &link,
                    &manifest,
                    variant,
                    optimization,
                    &directory,
                    &paths,
                    "/MACHINE:X86",
                );
                let image = Image::read(&dll, format!("harden.c x86 {name} {optimization}"), 0x14c);
                let build = image.build.clone();
                let exports = image.named_exports();
                assert_eq!(
                    exports.keys().map(String::as_str).collect::<Vec<_>>(),
                    strings(&manifest, "exports"),
                    "{build}: exports"
                );
                let (_, _, dll_bits) = image.header_fields();
                // The x86 data directory says 64 bytes for compatibility; the
                // structure's own Size field gives its real length.
                let (rva, directory_size) = image
                    .directory(IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG)
                    .expect("a load configuration");
                let config = image.offset(rva).unwrap();
                let declared = image.u32_at(config) as usize;
                let count_at = number(offsets, "se_handler_count") as usize;
                assert_eq!(
                    directory_size,
                    number(x86, "load_config_directory_size") as usize,
                    "{build}: load config directory size"
                );
                assert!(
                    declared >= count_at + 4 && config + declared <= image.raw.len(),
                    "{build}: load config Size {declared}"
                );
                let field_at = |key: &str| image.u32_at(config + number(offsets, key) as usize);
                let (file_bits, _, _) = image.header_fields();
                let facts = BTreeMap::from([
                    ("dynamic_base".to_owned(), dll_bits & 0x40 != 0),
                    ("nx_compat".to_owned(), dll_bits & 0x100 != 0),
                    (
                        "relocations".to_owned(),
                        !image.metadata.relocations.is_empty(),
                    ),
                    ("relocs_stripped".to_owned(), file_bits & 0x1 != 0),
                    ("no_seh".to_owned(), dll_bits & 0x400 != 0),
                    (
                        "se_handler_table".to_owned(),
                        field_at("se_handler_table") != 0,
                    ),
                    (
                        "se_handler_count_nonzero".to_owned(),
                        field_at("se_handler_count") != 0,
                    ),
                    (
                        "security_cookie".to_owned(),
                        field_at("security_cookie") != 0,
                    ),
                ]);
                assert_eq!(facts, expected_facts(variant), "{build}: facts");
                let statuses =
                    super::hardening_statuses(&serde_json::to_value(&facts).unwrap(), "x86");
                assert_eq!(
                    statuses,
                    super::status_map(field(variant, "statuses")),
                    "{build}: statuses"
                );
                println!(
                    "{build}: SEHandlerCount {}, cookie VA {:#x}",
                    field_at("se_handler_count"),
                    field_at("security_cookie")
                );
            }
        }
    }
}
