//! Stages 1 to 3 of the ordinary-code scorer (design section 5, outcomes 1
//! to 3): run `decompile_c_preview` at the truth RVA of one frozen identity,
//! under a per-function time limit, and classify the result as an analysis
//! error, a timeout, an Evidence fallback with its typed `CRefusal`, invalid
//! C, or C ready for recompilation.
//!
//! The checks on C are the audit's (`D:/Aletheia-build/c-ordinary-v1-audit-
//! 20261129/audit.py`) plus the AST validator: the AST exists and
//! `ast::check::validate(ast, Some(&ir))` reports nothing; the lifted
//! instructions start at the truth RVA and lie inside the truth chunks; no
//! renderer-generated machine register or flag name is among the C
//! identifier tokens; and the source is in the positive C subset the
//! harness compiles (WP8 round 6, review finding 1, replacing round 5's
//! blacklist: [`super::subset`] reads the source as the translation phases
//! do and refuses any token, keyword, declaration, or call outside it, so
//! every callee is a declared hook of a known family or the function's own
//! name), `c_invalid{construct:<kind>}`.
//!
//! [`emit_with_pdb`] runs the same stages with the frozen variant's
//! matching PDB passed to the decompiler (the supplemental scorecard only).

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use aletheia_core::analysis::{AnalysisError, AnalysisSnapshot};
use aletheia_core::cancellation::Cancellation;
use aletheia_core::cli::report::{EngineValue, Request, analyze_bytes};
use aletheia_core::decompile::DecompiledFunction;
use aletheia_core::decompile::ast::check::{self, Violation};
use aletheia_core::decompile::render::{Dialect, TokenKind};
use aletheia_core::decompile::{CRefusal, DecompileReport};
use aletheia_core::engines::EngineId;
use aletheia_core::ir;

use super::contract::{Construct, forbidden_construct};
use crate::manifest::ValueKind;
use crate::truth::FunctionTruth;

/// The instruction budget the audit used (`--count 10000`).
pub const INSTRUCTION_COUNT: u32 = 10_000;
/// T17 section 4.7: 30 s per function.
pub const FUNCTION_TIMEOUT: Duration = Duration::from_secs(30);

/// Why emitted C is invalid (design section 5, outcome 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Invalid {
    /// No AST, or a structural AST violation.
    Ast,
    /// A violation that ties the AST to the lifted code (instruction
    /// coverage, entry address, IR schema), or lifted instructions outside
    /// the truth chunks or not starting at the truth RVA.
    Origin,
    /// A renderer-generated register or flag identifier among the C tokens.
    MachineIdentifier,
    /// The C definition's result cannot carry the frozen signature's
    /// return: `void` over a non-void return, or an integer narrower than
    /// it ([`signature_issue`]). Checked after the others, from the
    /// definition the contract reads, before any build.
    Signature,
    /// A construct the harness never compiles ([`Construct`]).
    Construct(Construct),
}

impl Invalid {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ast => "ast",
            Self::Origin => "origin",
            Self::MachineIdentifier => "machine_identifier",
            Self::Signature => "signature",
            Self::Construct(construct) => construct.as_str(),
        }
    }
}

/// Emitted C that passed stages 1 to 3.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmittedC {
    /// The C function's own name (`func_<rva>`).
    pub name: String,
    pub source: String,
}

/// The result of stages 1 to 3 for one row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Emitted {
    AnalysisError {
        stage: &'static str,
        detail: String,
    },
    Timeout,
    /// `refusal` is the `CRefusal` code, refined by the operation kind at
    /// the refusal address when it has one (the audit's tag).
    Fallback {
        refusal: String,
    },
    Invalid {
        kind: Invalid,
        detail: String,
    },
    C(EmittedC),
}

/// Runs stages 1 to 3 for `function` of the image in `snapshot`.
pub fn emit(snapshot: &AnalysisSnapshot, function: &FunctionTruth, timeout: Duration) -> Emitted {
    let start = Instant::now();
    let deadline = start + timeout;
    let expired = move || Instant::now() >= deadline;
    let cancel = Cancellation::new(&expired);
    let outcome = catch_unwind(AssertUnwindSafe(|| run(snapshot, function, cancel)));
    let late = start.elapsed() >= timeout;
    match outcome {
        Err(_) => Emitted::AnalysisError {
            stage: "panic",
            detail: "the analysis panicked".to_owned(),
        },
        Ok(Err((_, AnalysisError::Cancelled(_)))) => Emitted::Timeout,
        Ok(_) if late => Emitted::Timeout,
        Ok(Err((stage, error))) => Emitted::AnalysisError {
            stage,
            detail: error.to_string(),
        },
        Ok(Ok(emitted)) => emitted,
    }
}

type StageResult<T> = Result<T, (&'static str, AnalysisError)>;

fn run(
    snapshot: &AnalysisSnapshot,
    function: &FunctionTruth,
    cancel: Cancellation<'_>,
) -> StageResult<Emitted> {
    let options = ir::simplify::Options::default();
    let report = snapshot
        .decompile_c_preview(function.rva, INSTRUCTION_COUNT, options, cancel)
        .map_err(|error| ("decompile", error))?;
    let lifted = snapshot
        .lift_ir_cancellable(function.rva, INSTRUCTION_COUNT, cancel)
        .map_err(|error| ("lift", error))?;
    Ok(classify(&report, &lifted, function))
}

/// Classifies one report and its lift against the truth.
pub fn classify(
    report: &DecompileReport,
    lifted: &ir::Function,
    function: &FunctionTruth,
) -> Emitted {
    let refusal = report
        .engines
        .get(&EngineId::Decompiler)
        .and_then(|section| section.value.as_ref())
        .and_then(|value| value.refusal);
    classify_parts(&report.decompiled, refusal, lifted, function)
}

/// [`classify`] of a decompiled function, its C refusal, and its lift.
pub fn classify_parts(
    decompiled: &DecompiledFunction,
    refusal: Option<CRefusal>,
    lifted: &ir::Function,
    function: &FunctionTruth,
) -> Emitted {
    if decompiled.dialect != Some(Dialect::C) {
        return Emitted::Fallback {
            refusal: refusal_tag(refusal, lifted),
        };
    }
    let Some(ast) = decompiled.ast.as_ref() else {
        return Emitted::Invalid {
            kind: Invalid::Ast,
            detail: "no AST".to_owned(),
        };
    };
    let violations = check::validate(ast, Some(lifted));
    if let Some(violation) = violations.iter().find(|item| !origin_violation(item)) {
        return Emitted::Invalid {
            kind: Invalid::Ast,
            detail: format!("{violation:?}"),
        };
    }
    if let Some(violation) = violations.first() {
        return Emitted::Invalid {
            kind: Invalid::Origin,
            detail: format!("{violation:?}"),
        };
    }
    if let Some(detail) = chunk_issue(lifted, function) {
        return Emitted::Invalid {
            kind: Invalid::Origin,
            detail,
        };
    }
    let identifiers: Vec<&str> = decompiled
        .tokens
        .iter()
        .filter(|token| token.kind == TokenKind::Identifier)
        .filter_map(|token| {
            decompiled
                .source
                .get(token.start..token.start.checked_add(token.len)?)
        })
        .collect();
    if let Some(detail) = identifier_issue(decompiled.tokens.is_empty(), &identifiers) {
        return Emitted::Invalid {
            kind: Invalid::MachineIdentifier,
            detail,
        };
    }
    checked_c(&ast.signature.name, &decompiled.source)
}

/// The last stage 3 check, on the C source itself: C outside the subset
/// ([`super::subset::check`]) is `c_invalid{construct:<kind>}`; anything
/// else is C ready for recompilation.
pub fn checked_c(name: &str, source: &str) -> Emitted {
    if let Some((construct, detail)) = forbidden_construct(source) {
        return Emitted::Invalid {
            kind: Invalid::Construct(construct),
            detail,
        };
    }
    Emitted::C(EmittedC {
        name: name.to_owned(),
        source: source.to_owned(),
    })
}

/// Stages 1 to 3 for `function` with the frozen variant's matching PDB at
/// `pdb` (verified by the caller), for the supplemental scorecard only.
/// The core's PDB-backed C preview is reachable only through its report
/// seam (`aletheia_core::cli::report::analyze_bytes` with `--pdb`, `--c`,
/// and `--ir`): the PDB bounds the procedure and proves its local tail
/// calls, and the lift checked against the truth is that procedure's.
/// The seam has no cancellation, so the time limit is a wall-clock wait on
/// a worker thread: past it the row is a `timeout` and the worker is left
/// to finish on its own. A PDB that does not give the procedure is
/// `analysis_error{debug_types}` (never a silent fallback to the headline's
/// analysis without the PDB).
pub fn emit_with_pdb(
    dll: &[u8],
    pdb: &Path,
    function: &FunctionTruth,
    timeout: Duration,
) -> Emitted {
    let request = Request {
        count: INSTRUCTION_COUNT,
        address: function.rva,
        ir: true,
        c_preview: true,
        pdb: Some(pdb.to_path_buf()),
        ..Request::default()
    };
    let raw = dll.to_vec();
    let truth = function.clone();
    let (sender, receiver) = mpsc::channel();
    let start = Instant::now();
    let spawned = std::thread::Builder::new()
        .name(format!("pdb-c-{:x}", function.rva))
        .spawn(move || {
            let outcome = catch_unwind(AssertUnwindSafe(|| {
                classify_pdb_report(analyze_bytes(String::new(), raw, &request), &truth)
            }));
            let _ = sender.send(outcome);
        });
    if let Err(error) = spawned {
        return Emitted::AnalysisError {
            stage: "thread",
            detail: error.to_string(),
        };
    }
    match receiver.recv_timeout(timeout) {
        Err(_) => Emitted::Timeout,
        Ok(_) if start.elapsed() >= timeout => Emitted::Timeout,
        Ok(Err(_)) => Emitted::AnalysisError {
            stage: "panic",
            detail: "the analysis panicked".to_owned(),
        },
        Ok(Ok(emitted)) => emitted,
    }
}

/// Stages 1 to 3 of one PDB-backed report.
fn classify_pdb_report(
    mut report: aletheia_core::cli::report::Report,
    function: &FunctionTruth,
) -> Emitted {
    let error = |stage: &str| {
        report
            .errors
            .iter()
            .find(|error| error.stage == stage)
            .map(|error| error.message.clone())
    };
    if report.debug_types.is_none() {
        return Emitted::AnalysisError {
            stage: "debug_types",
            detail: error("debug_types").unwrap_or_else(|| "the PDB gave no procedure".to_owned()),
        };
    }
    for stage in ["disassembly", "decompiled"] {
        if let Some(detail) = error(stage) {
            return Emitted::AnalysisError {
                stage: if stage == "disassembly" {
                    "disassembly"
                } else {
                    "decompile"
                },
                detail,
            };
        }
    }
    let Some(decompiled) = report.decompiled.take() else {
        let detail = report
            .errors
            .first()
            .map(|error| format!("{}: {}", error.stage, error.message))
            .unwrap_or_else(|| "no decompiled function".to_owned());
        return Emitted::AnalysisError {
            stage: "decompile",
            detail,
        };
    };
    let Some(lifted) = report.ir.take() else {
        return Emitted::AnalysisError {
            stage: "lift",
            detail: error("ir").unwrap_or_else(|| "no lift".to_owned()),
        };
    };
    let refusal = report
        .engines
        .get(&EngineId::Decompiler)
        .and_then(|section| section.value.as_ref())
        .and_then(|value| match value {
            EngineValue::Decompiler(preview) => preview.refusal,
            _ => None,
        });
    classify_parts(&decompiled, refusal, &lifted, function)
}

/// The violations that tie the AST to the lifted code rather than to its
/// own structure.
fn origin_violation(violation: &Violation) -> bool {
    matches!(
        violation,
        Violation::MissingCoverage { .. }
            | Violation::EntryAddress { .. }
            | Violation::IrSchemaVersion { .. }
    )
}

/// The audit's refusal tag: the `CRefusal` code, then `:<operation kind>`
/// when the refusal names an address and a lifted instruction is there.
fn refusal_tag(refusal: Option<CRefusal>, lifted: &ir::Function) -> String {
    let Some(refusal) = refusal else {
        return "unreported".to_owned();
    };
    let value = serde_json::to_value(refusal).unwrap_or_default();
    let code = value
        .get("code")
        .and_then(|code| code.as_str())
        .unwrap_or("unreported")
        .to_owned();
    let Some(address) = value.get("address").and_then(|address| address.as_u64()) else {
        return code;
    };
    let kind = lifted
        .instructions
        .iter()
        .find(|instruction| instruction.source.va == address)
        .and_then(|instruction| serde_json::to_value(&instruction.operation).ok())
        .and_then(|operation| operation.get("kind")?.as_str().map(str::to_owned));
    match kind {
        Some(kind) => format!("{code}:{kind}"),
        None => code,
    }
}

/// The audit's `c_wrong_entry` and `c_outside_truth_chunks` checks.
fn chunk_issue(lifted: &ir::Function, function: &FunctionTruth) -> Option<String> {
    let first = lifted.instructions.first()?;
    if first.source.rva.map(u64::from) != Some(function.rva) {
        return Some(format!(
            "the lift starts at {:?}, not the truth RVA {:#x}",
            first.source.rva, function.rva
        ));
    }
    let outside = lifted.instructions.iter().find(|instruction| {
        let Some(rva) = instruction.source.rva.map(u64::from) else {
            return true;
        };
        let end = rva + u64::from(instruction.source.byte_len);
        !function
            .chunks
            .iter()
            .any(|chunk| chunk.start <= rva && end <= chunk.start + chunk.size)
    });
    outside.map(|instruction| {
        format!(
            "the instruction at {:#x} is outside the truth chunks",
            instruction.source.va
        )
    })
}

/// Whether the C definition's result type `c_result` can carry the frozen
/// signature's return `returns`, as the oracle reads it (Win64: integers
/// and pointers in RAX, the low bits for a narrower integer; a by-value
/// record of 1, 2, 4, or 8 bytes in RAX, any other size through a hidden
/// pointer returned in RAX). Refused: a `void` result over a non-void
/// return, an integer result narrower than the return, and a return the C
/// renderer's integer results cannot carry (XMM). A wider integer result is
/// accepted (for example a `uint64_t` result over an `int` or a pointer
/// return): the oracle child reads the return at the frozen signature's
/// width on both sides (it masks RAX to the plan's `ret` bits, or classifies
/// the full 64-bit value for a pointer), never at the C result's declared
/// width, so the extra high bits of a wider result are not compared.
pub fn signature_issue(returns: &ValueKind, c_result: &str) -> Option<String> {
    let needed: u32 = match returns {
        ValueKind::Void => return None,
        ValueKind::Int { bits, .. } => u32::from(*bits),
        ValueKind::Pointer {} => 64,
        ValueKind::Record { bytes } => match bytes {
            1 | 2 | 4 | 8 => bytes * 8,
            _ => 64,
        },
        ValueKind::Xmm { .. } | ValueKind::Buffer { .. } | ValueKind::Callback {} => {
            return Some(format!(
                "the frozen return {returns:?} is not an integer register"
            ));
        }
    };
    let width = match c_result {
        "void" => return Some(format!("a void result over a {needed}-bit return")),
        "uint8_t" | "int8_t" => 8,
        "uint16_t" | "int16_t" => 16,
        "uint32_t" | "int32_t" => 32,
        "uint64_t" | "int64_t" | "void *" => 64,
        other => return Some(format!("unknown result type {other}")),
    };
    (width < needed).then(|| format!("a {width}-bit result over a {needed}-bit return"))
}

/// The machine identifier check over the C identifier tokens.
pub fn identifier_issue(no_tokens: bool, identifiers: &[&str]) -> Option<String> {
    if no_tokens {
        return Some("the C report has no tokens".to_owned());
    }
    identifiers
        .iter()
        .find(|name| machine_identifier(name))
        .map(|name| format!("identifier {name}"))
}

/// Register and flag names the renderer would generate: the audit's list
/// (`REGISTER_NAMES` and `NUMBERED_REGISTER`) and the C renderer tests'
/// additions (`mxcsr`, vector registers).
pub fn machine_identifier(name: &str) -> bool {
    const NAMES: &[&str] = &[
        "flags", "carry", "eflags", "rflags", "mxcsr", "rax", "eax", "ax", "al", "ah", "rcx",
        "ecx", "cx", "cl", "ch", "rdx", "edx", "dx", "dl", "dh", "rbx", "ebx", "bx", "bl", "bh",
        "rsp", "esp", "sp", "spl", "rbp", "ebp", "bp", "bpl", "rsi", "esi", "si", "sil", "rdi",
        "edi", "di", "dil", "rip", "eip",
    ];
    if NAMES.contains(&name) {
        return true;
    }
    let digits = |rest: &str| !rest.is_empty() && rest.bytes().all(|byte| byte.is_ascii_digit());
    if let Some(rest) = name.strip_prefix('r') {
        let number = rest.trim_end_matches(['b', 'w', 'd']);
        let suffix = rest.len() - number.len();
        if suffix <= 1
            && digits(number)
            && number.parse::<u8>().is_ok_and(|n| (8..=15).contains(&n))
            && !number.starts_with('0')
        {
            return true;
        }
    }
    ["xmm", "ymm", "zmm", "k", "st"]
        .iter()
        .any(|prefix| name.strip_prefix(prefix).is_some_and(digits))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn machine_identifiers_match_the_audit_and_renderer_lists() {
        for name in [
            "rax", "eax", "al", "ah", "r8", "r8d", "r15w", "r9b", "rflags", "flags", "carry",
            "xmm0", "ymm15", "zmm31", "k1", "st0", "mxcsr", "rip",
        ] {
            assert!(machine_identifier(name), "{name}");
        }
        for name in [
            "a",
            "arg1",
            "local_20",
            "r",
            "r7",
            "r16",
            "r08",
            "r8q",
            "r8dd",
            "xmm",
            "func_1000",
            "load_u32",
            "result",
            "rax_value",
            "seed",
            "kx",
            "state",
        ] {
            assert!(!machine_identifier(name), "{name}");
        }
    }

    #[test]
    fn the_result_must_carry_the_frozen_return() {
        let int = ValueKind::Int {
            bits: 32,
            signed: true,
        };
        let byte = ValueKind::Int {
            bits: 8,
            signed: false,
        };
        // Refused: void over a value, narrower than the return, XMM.
        assert!(signature_issue(&int, "void").is_some());
        assert!(signature_issue(&ValueKind::Pointer {}, "void").is_some());
        assert!(signature_issue(&int, "uint8_t").is_some());
        assert!(signature_issue(&int, "uint16_t").is_some());
        assert!(signature_issue(&ValueKind::Pointer {}, "uint32_t").is_some());
        assert!(signature_issue(&ValueKind::Record { bytes: 8 }, "uint32_t").is_some());
        assert!(signature_issue(&ValueKind::Record { bytes: 24 }, "uint32_t").is_some());
        assert!(
            signature_issue(
                &ValueKind::Xmm {
                    scalar: crate::manifest::XmmScalar::F64
                },
                "uint64_t"
            )
            .is_some()
        );
        // Accepted: equal widths, and wider integer results (the oracle
        // reads the declared width), and anything over void.
        assert_eq!(signature_issue(&int, "uint32_t"), None);
        assert_eq!(signature_issue(&int, "uint64_t"), None);
        assert_eq!(signature_issue(&byte, "uint32_t"), None);
        assert_eq!(signature_issue(&ValueKind::Pointer {}, "uint64_t"), None);
        assert_eq!(signature_issue(&ValueKind::Pointer {}, "void *"), None);
        assert_eq!(
            signature_issue(&ValueKind::Record { bytes: 24 }, "uint64_t"),
            None
        );
        assert_eq!(signature_issue(&ValueKind::Void, "void"), None);
        assert_eq!(signature_issue(&ValueKind::Void, "uint64_t"), None);
    }

    /// WP8 round 5, review L1: the last stage 3 check refuses a construct
    /// with its typed kind and passes the renderer's C.
    #[test]
    fn checked_c_refuses_forbidden_constructs() {
        let good = "uint32_t func_1000(uint32_t arg1) {\n    return (uint32_t)(arg1 + 1u);\n}\n";
        assert_eq!(
            checked_c("func_1000", good),
            Emitted::C(EmittedC {
                name: "func_1000".to_owned(),
                source: good.to_owned(),
            })
        );
        for (body, label) in [
            (
                "    return ((uint32_t (*)(uint32_t))(uint64_t)arg1)(arg1);",
                "construct:function_pointer",
            ),
            ("    __asm int 3", "construct:inline_asm"),
            (
                "#include <windows.h>\n    return arg1;",
                "construct:include",
            ),
            ("#define arg1 0\n    return arg1;", "construct:define"),
            (
                "    __declspec(thread) static uint32_t v;\n    return v;",
                "construct:declspec",
            ),
        ] {
            let source = format!("uint32_t func_1000(uint32_t arg1) {{\n{body}\n}}\n");
            match checked_c("func_1000", &source) {
                Emitted::Invalid { kind, .. } => assert_eq!(kind.as_str(), label, "{body}"),
                other => panic!("{body}: {other:?}"),
            }
        }
    }

    /// WP8 round 5 review, finding 1: the reviewer's samples
    /// (`WP8-round5-review/l1/w_*.c`, byte for byte), which round 5's
    /// blacklist did not refuse, are each refused
    /// with a typed `c_invalid{construct:<kind>}`: as written (their first
    /// line is the reviewer's `typedef` stand-in for `<stdint.h>`) and as
    /// the emitted C alone (that line removed), where each refusal is the
    /// construct the sample hides.
    #[test]
    fn the_round5_review_samples_are_refused() {
        let samples: [(&str, &str, &str); 10] = [
            (
                "w_c_digraph.c",
                r#"typedef unsigned char uint8_t; typedef unsigned short uint16_t; typedef unsigned int uint32_t; typedef unsigned long long uint64_t; typedef int int32_t;
%:define X 1
uint64_t func_1000(uint64_t arg1) {
    return arg1 + X;
}
"#,
                "construct:digraph",
            ),
            (
                "w_c_digraph2.c",
                r#"typedef unsigned char uint8_t; typedef unsigned short uint16_t; typedef unsigned int uint32_t; typedef unsigned long long uint64_t; typedef int int32_t; typedef unsigned long long uintptr_t;
%:define X 1
uint64_t func_1000(uint64_t arg1) <%
    return arg1 + X;
%>
"#,
                "construct:digraph",
            ),
            (
                "w_c_digraph_pragma.c",
                r#"typedef unsigned char uint8_t; typedef unsigned short uint16_t; typedef unsigned int uint32_t; typedef unsigned long long uint64_t; typedef int int32_t; typedef unsigned long long uintptr_t;
%:pragma comment(linker, "/include:foo")
uint64_t func_1000(uint64_t arg1) {
    return arg1;
}
"#,
                "construct:digraph",
            ),
            (
                "w_c_splice_declspec.c",
                r#"typedef unsigned char uint8_t; typedef unsigned short uint16_t; typedef unsigned int uint32_t; typedef unsigned long long uint64_t; typedef int int32_t; typedef unsigned long long uintptr_t;
uint64_t func_1000(uint64_t arg1) {
    return arg1;
}
__decl\
spec(dllexport) int x;
"#,
                "construct:declspec",
            ),
            (
                "w_c_splice_fp.c",
                r#"typedef unsigned char uint8_t; typedef unsigned short uint16_t; typedef unsigned int uint32_t; typedef unsigned long long uint64_t; typedef int int32_t;
uint64_t func_1000(uint64_t arg1) {
    extern uint64_t aletheia_image_address(uint32_t rva);
    uint64_t (\n*v1)(uint64_t) = (void *)(aletheia_image_address((uint32_t)0x30b0ULL));
    return v1(arg1);
}
"#,
                "construct:token",
            ),
            (
                "w_c_splice_typedef.c",
                r#"typedef unsigned char uint8_t; typedef unsigned short uint16_t; typedef unsigned int uint32_t; typedef unsigned long long uint64_t; typedef int int32_t; typedef unsigned long long uintptr_t;
uint64_t func_1000(uint64_t arg1) {
    extern uint64_t aletheia_image_address(uint32_t rva);
    typ\
edef uint64_t F(uint64_t);
    F *v1 = (void *)(aletheia_image_address((uint32_t)0x30b0ULL) - (uint64_t)0x2000ULL);
    return v1(arg1);
}
"#,
                "construct:typedef",
            ),
            (
                "w_c_typeof.c",
                r#"typedef unsigned char uint8_t; typedef unsigned short uint16_t; typedef unsigned int uint32_t; typedef unsigned long long uint64_t; typedef int int32_t;
uint64_t func_1000(uint64_t arg1) {
    extern uint64_t aletheia_image_address(uint32_t rva);
    __typeof__(func_1000) *v1 = (void *)(aletheia_image_address((uint32_t)0x30b0ULL) - (uint64_t)0x2000ULL);
    return v1(arg1);
}
"#,
                "construct:typeof",
            ),
            (
                "w_c_typeof2.c",
                r#"typedef unsigned char uint8_t; typedef unsigned short uint16_t; typedef unsigned int uint32_t; typedef unsigned long long uint64_t; typedef int int32_t; typedef unsigned long long uintptr_t;
uint64_t func_1000(uint64_t arg1) {
    extern uint64_t aletheia_image_address(uint32_t rva);
    __typeof__(&func_1000) v1 = (void *)(aletheia_image_address((uint32_t)0x30b0ULL) - (uint64_t)0x2000ULL);
    return v1(arg1);
}
"#,
                "construct:typeof",
            ),
            (
                "w_c_typeof3.c",
                r#"typedef unsigned char uint8_t; typedef unsigned short uint16_t; typedef unsigned int uint32_t; typedef unsigned long long uint64_t; typedef int int32_t; typedef unsigned long long uintptr_t;
uint64_t func_1000(uint64_t arg1) {
    extern uint64_t aletheia_image_address(uint32_t rva);
    __typeof__(func_1000) *v1 = (void *)(aletheia_image_address((uint32_t)0x30b0ULL) - (uint64_t)0x2000ULL);
    return v1(arg1);
}
"#,
                "construct:typeof",
            ),
            (
                "w_c_typeof_kw.c",
                r#"typedef unsigned char uint8_t; typedef unsigned short uint16_t; typedef unsigned int uint32_t; typedef unsigned long long uint64_t; typedef int int32_t; typedef unsigned long long uintptr_t;
uint64_t func_1000(uint64_t arg1) {
    extern uint64_t aletheia_image_address(uint32_t rva);
    typeof(&func_1000) v1 = (void *)(aletheia_image_address((uint32_t)0x30b0ULL));
    return v1(arg1);
}
"#,
                "construct:typeof",
            ),
        ];
        for (file, source, expected) in samples {
            let alone = source.split_once('\n').unwrap().1;
            for (form, text, want) in [
                ("as written", source, "construct:typedef"),
                ("emitted C alone", alone, expected),
            ] {
                let label = match checked_c("func_1000", text) {
                    Emitted::Invalid { kind, .. } => kind.as_str(),
                    other => panic!("{file} {form}: {other:?}"),
                };
                assert_eq!(label, want, "{file} {form}");
            }
        }
        // The evasion of finding 1 without `typeof`: a call into the module
        // copy's code through a plain identifier, and an extern after other
        // code or after a tab that reaches the runtime's image base.
        for (body, expected) in [
            (
                "    extern uint64_t aletheia_image_address(uint32_t rva);\n    void *v1 = (void *)(aletheia_image_address((uint32_t)0x30b0ULL) - (uint64_t)0x2000ULL);\n    return v1(arg1);",
                "construct:callee",
            ),
            (
                "    uint64_t v1 = 0; extern uint64_t aletheia_rt_image_base;\n    return v1;",
                "construct:runtime_name",
            ),
            (
                "\textern uint64_t aletheia_rt_image_base(void);\n    return arg1;",
                "construct:runtime_name",
            ),
        ] {
            let source = format!("uint64_t func_1000(uint64_t arg1) {{\n{body}\n}}\n");
            match checked_c("func_1000", &source) {
                Emitted::Invalid { kind, .. } => assert_eq!(kind.as_str(), expected, "{body}"),
                other => panic!("{body}: {other:?}"),
            }
        }
    }

    #[test]
    fn the_identifier_check_refuses_reports_without_tokens() {
        assert!(identifier_issue(true, &[]).is_some());
        assert_eq!(identifier_issue(false, &["a", "b"]), None);
        assert_eq!(
            identifier_issue(false, &["a", "ecx"]).as_deref(),
            Some("identifier ecx")
        );
    }
}
