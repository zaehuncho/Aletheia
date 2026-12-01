//! Entry functions shared by the coverage-guided fuzz targets in `rust/fuzz`
//! and the stable regression replay in `aletheia-core/tests/regressions.rs`
//! (suite plan T17-P5, section 4.9).
//!
//! Each entry takes the raw input bytes, the same bytes libFuzzer hands a
//! target and the same bytes a `.hex` regression decodes to, so a crash found
//! by the fuzzer replays byte for byte on stable. An entry returns `Ok(())`
//! when the parser accepted the input and `Err(reason)` when it rejected it
//! cleanly; both are normal outcomes. A panic, in the parser or in one of the
//! invariant checks below, is the finding.
//!
//! **Regression files.** `tests/regressions/<target>/<prefix>.hex` holds one
//! input as hex text: whitespace between digit pairs is ignored and `#`
//! starts a comment that runs to the end of the line. A comment line of the
//! form `# expect: accept` or `# expect-error: <text>` states the outcome the
//! replay must see (`<text>` must occur in the rejection reason); without one
//! the replay only requires that the entry returns. `<prefix>` is the first
//! [`HEX_NAME_LEN`] lowercase hex digits of the SHA-256 of the decoded bytes.
//! [`encode_case`] writes this format and [`parse_case`] reads it.
//!
//! Every loop here is bounded by the input length or a fixed constant, and
//! inputs over [`MAX_INPUT_BYTES`] are rejected before any parser runs.
#![allow(dead_code)]

use aletheia_core::cancellation::Cancellation;
use aletheia_core::disasm::{self, DisassemblyLimits};
use aletheia_core::fixture_vm::{self, Input, Program};
use aletheia_core::ir::evaluate::EvalError;
use aletheia_core::{pe, project, recovered};

/// Largest input an entry accepts. libFuzzer's default `-max_len` is far below
/// this; the bound keeps a hand-written regression from running unbounded.
pub const MAX_INPUT_BYTES: usize = 4 << 20;

/// Hex digits of the SHA-256 prefix in a regression file name.
pub const HEX_NAME_LEN: usize = 16;

/// Bytes per line when [`encode_case`] writes a file.
const HEX_LINE_BYTES: usize = 32;

/// One fuzz entry: `Ok` for accepted input, `Err` with the parser's reason
/// for cleanly rejected input.
pub type Entry = fn(&[u8]) -> Result<(), String>;

/// Every target, by the name its `rust/fuzz/fuzz_targets/<name>.rs` file and
/// its `tests/regressions/<name>/` directory use.
pub const TARGETS: [(&str, Entry); 5] = [
    ("pe_parse", pe_parse),
    ("disasm_recursive", disasm_recursive),
    ("project_read", project_read),
    ("alvm", alvm),
    ("alrec", alrec),
];

/// Look a target up by name.
pub fn entry(name: &str) -> Option<Entry> {
    TARGETS
        .iter()
        .find(|(target, _)| *target == name)
        .map(|&(_, entry)| entry)
}

fn check_size(data: &[u8]) -> Result<(), String> {
    if data.len() > MAX_INPUT_BYTES {
        return Err(format!(
            "input of {} bytes exceeds the {MAX_INPUT_BYTES}-byte fuzz entry limit",
            data.len()
        ));
    }
    Ok(())
}

/// `pe::parse_bytes`: the parser fails closed with a reason, and an accepted
/// image reports a consistent section table.
pub fn pe_parse(data: &[u8]) -> Result<(), String> {
    check_size(data)?;
    let info = pe::parse_bytes(data);
    if !info.ok {
        return Err(info
            .error
            .expect("a rejected PE must carry its reason in `error`"));
    }
    assert!(info.error.is_none(), "an accepted PE reported an error");
    assert_eq!(
        info.sections.len(),
        usize::from(info.n_sections),
        "section list disagrees with the declared section count"
    );
    if let Some(name) = &info.entry_section {
        assert!(
            info.sections.iter().any(|section| &section.name == name),
            "entry section {name:?} is not in the section list"
        );
    }
    Ok(())
}

/// Limits for [`disasm_recursive`], small enough for fuzzing throughput.
const DISASM_LIMITS: DisassemblyLimits = DisassemblyLimits {
    max_instructions: 4096,
    max_decode_attempts: 8192,
    max_work_items: 4096,
    follow_calls: true,
};

/// `disasm::disassemble_recursive_bounded` over one region.
///
/// Input layout: byte 0 holds flags (bit 0 selects 64-bit over 32-bit, bit 1
/// stops following calls, bit 2 places the region at the top of the address
/// space so its end overflows), the low two bits of byte 1 give the number of
/// entries (0 to 3), then each entry is a little-endian `u16` offset from the
/// region base, and the remaining bytes are the code. Inputs shorter than the
/// header are rejected.
pub fn disasm_recursive(data: &[u8]) -> Result<(), String> {
    check_size(data)?;
    let [flags, count, rest @ ..] = data else {
        return Err("disassembly input needs a two-byte header".into());
    };
    let entry_count = usize::from(count & 3);
    let Some((offsets, code)) = rest.split_at_checked(entry_count * 2) else {
        return Err("disassembly input is shorter than its entry list".into());
    };
    let bits = if flags & 1 != 0 { 64 } else { 32 };
    let base = if flags & 4 != 0 {
        // Half the region lies past u64::MAX, which the walker must refuse.
        u64::MAX - (code.len() as u64) / 2
    } else if bits == 64 {
        0x1_4000_1000
    } else {
        0x40_1000
    };
    let entries: Vec<u64> = offsets
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&pair| base.wrapping_add(u64::from(u16::from_le_bytes(pair))))
        .collect();
    let limits = DisassemblyLimits {
        follow_calls: flags & 2 == 0,
        ..DISASM_LIMITS
    };
    let result = disasm::disassemble_recursive_bounded(code, base, &entries, bits, limits);
    let diagnostics = &result.diagnostics;
    assert!(result.instructions.len() <= limits.max_instructions);
    assert!(diagnostics.decode_attempts <= limits.max_decode_attempts);
    assert!(diagnostics.work_items <= limits.max_work_items);
    let end = base.checked_add(code.len() as u64);
    if end.is_none() {
        assert!(
            result.instructions.is_empty(),
            "a region whose end overflows decoded instructions"
        );
        return Ok(());
    }
    let mut previous = None;
    for instruction in &result.instructions {
        assert!(
            previous.is_none_or(|address| address < instruction.address),
            "instructions are not strictly ordered by address"
        );
        previous = Some(instruction.address);
        let start = instruction
            .address
            .checked_sub(base)
            .expect("instruction below the region base");
        let start = usize::try_from(start).expect("instruction offset fits usize");
        let size = instruction.size as usize;
        assert!(size > 0, "zero-length instruction");
        let bytes = code
            .get(start..start.saturating_add(size))
            .expect("instruction runs past the region");
        assert_eq!(
            bytes, instruction.bytes,
            "instruction bytes differ from code"
        );
    }
    for &entry in &result.function_entries {
        assert!(
            entry >= base && entry - base < code.len() as u64,
            "function entry {entry:#x} lies outside the region"
        );
    }
    Ok(())
}

/// `project::Project::from_bytes`.
pub fn project_read(data: &[u8]) -> Result<(), String> {
    check_size(data)?;
    project::Project::from_bytes(data).map(|_| ())
}

/// Inputs every accepted `alvm` program runs on.
const ALVM_INPUTS: [Input; 3] = [
    Input {
        addend: 0,
        count: 0,
        slots: [0; 4],
    },
    Input {
        addend: u32::MAX,
        count: 8,
        slots: [0x8000_0000, 1, 2, 3],
    },
    Input {
        addend: 42,
        count: 20,
        slots: [0xaf, 0x200, 3, 0x11],
    },
];

/// Step budget for the direct and lifted runs of an `alvm` program.
const ALVM_STEPS: u32 = 64;

/// `fixture_vm::Program::parse`, then the bounded lift, and a differential
/// check: the interpreter and the lifted IR must agree on every input,
/// returning the same output or trapping at the same offset.
pub fn alvm(data: &[u8]) -> Result<(), String> {
    check_size(data)?;
    let program = Program::parse(data).map_err(|error| error.to_string())?;
    let analysis = program
        .analyze(Cancellation::NEVER)
        .expect("a parsed fixture VM program must lift");
    assert_eq!(
        analysis.evidence.instructions.len(),
        program.metadata().instruction_count,
        "listing length disagrees with the instruction count"
    );
    for input in ALVM_INPUTS {
        match (
            program.run(input, ALVM_STEPS),
            fixture_vm::run_lifted(&analysis.ir, input, ALVM_STEPS),
        ) {
            (Ok(direct), Ok(lifted)) => {
                assert_eq!(direct, lifted, "{input:?}");
                assert!(direct.steps <= ALVM_STEPS);
            }
            (
                Err(fixture_vm::Error::Offset(a)),
                Err(fixture_vm::Error::Ir(EvalError::MissingInstruction(b))),
            )
            | (
                Err(fixture_vm::Error::Unsupported(a)),
                Err(fixture_vm::Error::Ir(EvalError::Unsupported(b))),
            )
            | (
                Err(fixture_vm::Error::StepBudget(a)),
                Err(fixture_vm::Error::Ir(EvalError::StepBudget(b))),
            ) => assert_eq!(u64::from(a), b, "{input:?}"),
            (
                Err(fixture_vm::Error::UndefinedCondition(_)),
                Err(fixture_vm::Error::Ir(EvalError::UndefinedFlag(_))),
            ) => {}
            (direct, lifted) => {
                panic!("{input:?}: direct {direct:?} disagrees with lifted {lifted:?}")
            }
        }
    }
    Ok(())
}

/// `recovered::Snapshot::from_bytes`, then a bounded disassembly of an
/// accepted snapshot from its manifest entry.
pub fn alrec(data: &[u8]) -> Result<(), String> {
    check_size(data)?;
    let snapshot = recovered::Snapshot::from_bytes(data.to_vec(), Cancellation::NEVER)
        .map_err(|error| error.to_string())?;
    assert!(snapshot.matches_bytes(data) && snapshot.byte_len() == data.len());
    let metadata = snapshot.metadata();
    let manifest_len = data
        .get(8..12)
        .map(|field| u32::from_le_bytes([field[0], field[1], field[2], field[3]]) as usize)
        .expect("an accepted snapshot has a manifest length field");
    assert_eq!(metadata.payload_file_offset, 12 + manifest_len);
    assert_eq!(
        metadata.payload_bytes,
        data.len() - metadata.payload_file_offset
    );
    let view = snapshot
        .disassemble(0, 32, true, Cancellation::NEVER)
        .expect("an accepted snapshot must disassemble from its entry");
    assert!(view.instructions.len() <= 32);
    Ok(())
}

/// The outcome a regression file states.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expect {
    /// No directive: the entry must return, either way.
    Any,
    /// `# expect: accept`.
    Accept,
    /// `# expect-error: <text>`: rejected with a reason containing `<text>`.
    Reject(String),
}

/// One decoded regression file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Case {
    pub bytes: Vec<u8>,
    pub expect: Expect,
}

/// Read the `.hex` format described in the module documentation.
pub fn parse_case(text: &str) -> Result<Case, String> {
    if text.len() > 4 * MAX_INPUT_BYTES {
        return Err("regression text exceeds the size limit".into());
    }
    let mut bytes = Vec::new();
    let mut expect = Expect::Any;
    for (index, line) in text.lines().enumerate() {
        let line_no = index + 1;
        let (data, comment) = match line.find('#') {
            Some(at) => (&line[..at], Some(line[at + 1..].trim())),
            None => (line, None),
        };
        if let Some(comment) = comment {
            let directive = if let Some(value) = comment.strip_prefix("expect-error:") {
                Some(Expect::Reject(value.trim().to_owned()))
            } else if let Some(value) = comment.strip_prefix("expect:") {
                match value.trim() {
                    "accept" => Some(Expect::Accept),
                    other => return Err(format!("line {line_no}: unknown expectation {other:?}")),
                }
            } else {
                None
            };
            if let Some(directive) = directive {
                if expect != Expect::Any {
                    return Err(format!("line {line_no}: second expectation"));
                }
                if directive == Expect::Reject(String::new()) {
                    return Err(format!("line {line_no}: empty expected error"));
                }
                expect = directive;
            }
        }
        let mut high = None;
        for ch in data.chars() {
            if ch.is_whitespace() {
                if high.is_some() {
                    return Err(format!("line {line_no}: digit pair split by whitespace"));
                }
                continue;
            }
            let digit = ch
                .to_digit(16)
                .ok_or_else(|| format!("line {line_no}: {ch:?} is not a hex digit"))?
                as u8;
            match high.take() {
                None => high = Some(digit),
                Some(upper) => {
                    if bytes.len() == MAX_INPUT_BYTES {
                        return Err("regression input exceeds the fuzz entry limit".into());
                    }
                    bytes.push((upper << 4) | digit);
                }
            }
        }
        if high.is_some() {
            return Err(format!("line {line_no}: odd number of hex digits"));
        }
    }
    Ok(Case { bytes, expect })
}

/// Write `bytes` in the `.hex` format, after `comment` (one `#` line per
/// comment line) and the expectation directive, if any.
pub fn encode_case(bytes: &[u8], comment: &str, expect: &Expect) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 3 + comment.len() + 64);
    for line in comment.lines() {
        out.push_str("# ");
        out.push_str(line);
        out.push('\n');
    }
    match expect {
        Expect::Any => {}
        Expect::Accept => out.push_str("# expect: accept\n"),
        Expect::Reject(text) => {
            out.push_str("# expect-error: ");
            out.push_str(text);
            out.push('\n');
        }
    }
    for line in bytes.chunks(HEX_LINE_BYTES) {
        for (index, byte) in line.iter().enumerate() {
            if index > 0 {
                out.push(' ');
            }
            out.push(DIGITS[usize::from(byte >> 4)] as char);
            out.push(DIGITS[usize::from(byte & 15)] as char);
        }
        out.push('\n');
    }
    out
}

/// Check a decoded case against its entry. `Ok` describes the outcome;
/// `Err` says how it broke the stated expectation. A panic propagates.
pub fn check_case(entry: Entry, case: &Case) -> Result<String, String> {
    let outcome = entry(&case.bytes);
    match (&case.expect, outcome) {
        (Expect::Any, Ok(())) | (Expect::Accept, Ok(())) => Ok("accepted".into()),
        (Expect::Any, Err(reason)) => Ok(format!("rejected: {reason}")),
        (Expect::Reject(text), Err(reason)) if reason.contains(text.as_str()) => {
            Ok(format!("rejected: {reason}"))
        }
        (Expect::Reject(text), Err(reason)) => Err(format!(
            "expected a rejection containing {text:?}, got {reason:?}"
        )),
        (Expect::Reject(text), Ok(())) => Err(format!(
            "expected a rejection containing {text:?}, input was accepted"
        )),
        (Expect::Accept, Err(reason)) => Err(format!("expected acceptance, got {reason:?}")),
    }
}
