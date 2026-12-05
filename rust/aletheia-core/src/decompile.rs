//! Lightweight x64 → C-flavored pseudocode emitter.
//!
//! Trade-off honest up front: this is **not** a port of the full Python
//! pipeline (`ir.py` + `dataflow.py` + `simplify.py` + `structuring.py` +
//! `decompile.py`, ~4,500 LoC of SSA-driven analysis). It's a lightweight
//! lowering that reads a function's disassembly and emits per-instruction
//! C-flavored statements. It recognizes if-then triangles and single-entry,
//! post-test loops with a comparison immediately before the back edge. Other flow
//! stays in `goto` + label form, which is legal C and honest about the
//! shape the analyzer actually recovered.
//!
//! For full SSA + memory-SSA + opaque-predicate simplification + Cifuentes-
//! style structuring + labeled loops + type/signature inference, run the
//! Python side:
//!
//! ```text
//! python aletheia.py decompile <path> --rva <RVA>
//! ```
//!
//! ## What this emits
//!
//! - `void func_<rva>(void) { ... }`
//! - `<reg> = <expr>;` for `mov` / `lea` / arithmetic / bitwise
//! - `_flags = cmp(a, b);` / `_flags = test(a, b);` for flag-setters
//! - `if (<cond>) { <block> }` for the if-then triangle pattern
//! - `do { <block> } while (<cond>);` for simple post-test loops
//! - `if (<cond>) goto L_<addr>;` and `L_<addr>:` for anything else
//! - `call(fn_<addr>);` for direct calls, `call(<op>);` for indirect
//! - `return;` for `ret`
//! - `_asm("<mnemonic> <ops>");` fallback so nothing is silently dropped
//!
//! Register names stay as-is (`rax`, `rbx`, ...); no SSA renaming.
//! Correctness contract: every instruction contributes exactly one line;
//! no drops, no fabrication.

use crate::disasm::{BasicBlock, Instruction};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

pub mod ast;
pub mod c_runtime;
#[expect(
    dead_code,
    reason = "The AST lowering package will consume the block graph"
)]
pub(crate) mod cfg;
pub mod eval;
mod exception;
pub(crate) mod idioms;
mod lower;
pub(crate) mod native;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "The AST presentation pass will consume these helpers"
    )
)]
pub(crate) mod present;
pub mod render;
mod structure;
mod table_dispatch;
pub(crate) mod vars;

pub use idioms::crc::{CrcBitLoop, CrcKind, CrcLoop};
pub use idioms::hash::{HashAlgorithm, HashConstant, HashLoop};
pub use idioms::memory::{MemoryAccess, MemoryAccessKind, MemoryLoop, MemoryLoopKind};
pub use idioms::murmur::MurmurLoop;

/// Selects the pseudocode renderer for the lifted native IR.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Renderer {
    Legacy,
    #[default]
    Ast,
    /// Try C for supported native functions, with Evidence as the fallback.
    C,
}

/// Why a native function could not be rendered as complete C.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum CRefusal {
    #[error("Disassembly stopped before traversal completed.")]
    IncompleteTraversal,
    #[error("The selected function has no lifted instructions.")]
    EmptyFunction,
    #[error("The function has an unresolved control-flow transfer.")]
    UnresolvedTransfer,
    #[error("The entry jump at {address:#x} has an unproven tail target at {target:#x}.")]
    UnprovenTailTransfer { address: u64, target: u64 },
    #[error(
        "The jump at {address:#x} to a separate procedure at {target:#x} has no proved tail-call frame contract."
    )]
    UnprovenProcedureJump { address: u64, target: u64 },
    #[error(
        "The tail jump at {address:#x} through import slot {slot:#x} has no complete C call contract."
    )]
    UnprovenImportTailTransfer { address: u64, slot: u64 },
    #[error("The stack tail dispatch at {address:#x} has no complete C call contract.")]
    UnprovenTailDispatch { address: u64 },
    #[error("The callback tail at {address:#x} has no complete C call contract.")]
    UnprovenCallbackTail { address: u64 },
    #[error("The function has exception handling that the C renderer cannot express.")]
    ExceptionHandling,
    #[error("The function's signature cannot be expressed by the current C renderer.")]
    UnsupportedSignature,
    #[error("The function's return value cannot be recovered on every path.")]
    UnresolvedReturn,
    #[error("The instruction at {address:#x} cannot be expressed by the current C renderer.")]
    UnsupportedInstruction { address: u64 },
    #[error("C projection refused SETcc at {address:#x} because {reason}.")]
    SetCondition {
        address: u64,
        reason: SetConditionRefusal,
    },
    #[error("C projection refused the scalar XMM move at {address:#x} because {reason}.")]
    ScalarMove {
        address: u64,
        reason: ScalarMoveRefusal,
    },
    #[error("The recovered stack frame is incomplete.")]
    PartialFrame,
    #[error("The selected arithmetic simplification requires Evidence rendering.")]
    ArithmeticSimplification,
    #[error("The function's variable bindings are unavailable.")]
    MissingRegisterFlow,
    #[error("The C renderer could not represent the function's control-flow joins.")]
    UnsupportedJoin,
    #[error("The function's structured representation did not validate.")]
    InvalidAst,
    #[error("The function reached the C renderer's report size limit.")]
    ReportLimit,
    #[error("The C renderer could not express {stage}.")]
    UnsupportedProjection {
        #[serde(default, skip_serializing_if = "ProjectionStage::is_unknown")]
        stage: ProjectionStage,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        address: Option<u64>,
    },
    #[error("The renderer reached its source output limit.")]
    OutputLimit,
}

/// The check that prevented a complete C projection.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[serde(rename_all = "snake_case")]
pub enum ProjectionStage {
    #[default]
    #[error("the function's data or control flow")]
    Unknown,
    #[error("the stack and memory accesses")]
    Stack,
    #[error("a structured statement")]
    Statement,
    #[error("an expression")]
    Expression,
    #[error("the loop's transfers or updates")]
    Loop,
    #[error("the control-flow edge assignments")]
    EdgeAssignments,
    #[error("the reaching branch operands")]
    PredicateCaptures,
    #[error("the condition values")]
    Conditions,
    #[error("the scalar vector register state")]
    Scalars,
    #[error("the division replacements")]
    Divisions,
    #[error("the selection replacements")]
    Selections,
    #[error("the local variable declarations")]
    Declarations,
}

impl ProjectionStage {
    fn is_unknown(&self) -> bool {
        *self == Self::Unknown
    }
}

/// The reaching condition that prevents a byte predicate from being expressed in C.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[serde(rename_all = "snake_case")]
pub enum SetConditionRefusal {
    #[error("the flags reach SETcc through a join or the entry")]
    FlagsNotDefined,
    #[error("the flag definition does not reach SETcc on a straight path")]
    NotStraight,
    #[error("the flags come from a floating-point comparison")]
    FloatingPoint,
    #[error("the predicate depends on parity")]
    Parity,
    #[error("the flags do not come from a typed integer comparison")]
    NotComparison,
    #[error("there is no typed predicate for this condition")]
    Condition,
    #[error("more than one conditional instruction reads the same flags")]
    SharedFlags,
    #[error("the predicate would need a capture inside a branch condition")]
    CaptureInCondition,
}

/// Why a scalar XMM move falls back to Evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[serde(rename_all = "snake_case")]
pub enum ScalarMoveRefusal {
    #[error("the function has multiple control-flow paths or no single terminal return")]
    ControlFlow,
    #[error("the function makes a call")]
    Call,
    #[error("the function addresses or writes the stack")]
    StackEscape,
    #[error("a later instruction observes bits above the scalar value")]
    UpperLaneObserved,
    #[error("the read width differs from the width of the reaching definition")]
    MixedWidth,
    #[error("no accepted definition reaches the scalar read")]
    UndefinedSource,
    #[error("the function writes a nonvolatile XMM register")]
    NonvolatileWrite,
}

/// Metadata for an explicit C preview. The pseudocode is carried separately.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CPreviewReport {
    /// The dialect actually rendered. Legacy text has no structured dialect.
    pub dialect: Option<render::Dialect>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refusal: Option<CRefusal>,
}

/// Pseudocode with optional per-engine metadata for desktop clients.
#[derive(Debug, Serialize, Deserialize)]
pub struct DecompileReport {
    #[serde(flatten)]
    pub decompiled: DecompiledFunction,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub engines: std::collections::BTreeMap<
        crate::engines::EngineId,
        crate::engines::EngineSection<CPreviewReport>,
    >,
}

impl DecompileReport {
    pub(crate) fn with_c_preview(
        decompiled: DecompiledFunction,
        prepared: Option<&crate::analysis::PreparedWin64Ir>,
        count: u32,
    ) -> Self {
        let section = CPreviewReport::section(&decompiled, prepared, count);
        Self {
            decompiled,
            engines: [(crate::engines::EngineId::Decompiler, section)].into(),
        }
    }
}

impl From<DecompiledFunction> for DecompileReport {
    fn from(decompiled: DecompiledFunction) -> Self {
        Self {
            decompiled,
            engines: Default::default(),
        }
    }
}

impl CPreviewReport {
    pub(crate) fn section(
        source: &DecompiledFunction,
        prepared: Option<&crate::analysis::PreparedWin64Ir>,
        count: u32,
    ) -> crate::engines::EngineSection<Self> {
        use crate::engines::{
            DECOMPILER_SCHEMA, EngineBudget, EngineCompleteness, EngineDiagnostic, EngineSection,
        };

        let refusal = prepared.map_or(Some(CRefusal::EmptyFunction), |ir| ir.c_refusal);
        let diagnostics = refusal
            .map(|reason| EngineDiagnostic {
                code: "decompiler.c.incomplete".into(),
                message: reason.to_string(),
            })
            .into_iter()
            .collect();
        EngineSection {
            schema: DECOMPILER_SCHEMA,
            completeness: if refusal.is_some() {
                EngineCompleteness::Partial
            } else {
                EngineCompleteness::Complete
            },
            budget_used: vec![EngineBudget {
                metric: "lifted_instructions".into(),
                used: prepared.map_or(0, |ir| ir.function().instructions.len() as u64),
                unit: "instructions".into(),
                limit: Some(
                    count
                        .clamp(1, crate::analysis::MAX_INSTRUCTION_COUNT)
                        .into(),
                ),
            }],
            diagnostics,
            value: Some(Self {
                dialect: source.dialect,
                refusal,
            }),
        }
    }
}

/// Result of a decompile pass.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecompiledFunction {
    pub name: String,
    /// The rendered C-flavored source.
    pub source: String,
    /// Honest notes about what was and wasn't recovered.
    pub warnings: Vec<String>,
    /// One-based rendered source lines and their instruction addresses.
    #[serde(default)]
    pub source_locations: Vec<SourceLocation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_flow: Option<ControlFlowPresentation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub irreducible_flow: Option<IrreducibleFlow>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub predicate_reduction: Option<crate::ir::simplify::PredicateReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dispatcher_reduction: Option<crate::ir::simplify::DispatcherReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mba_reduction: Option<crate::ir::simplify::MbaReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub string_recovery: Option<crate::ir::strings::Report>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub import_calls: Vec<crate::win32_api::ImportCall>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vtable_writes: Vec<VtableWrite>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub virtual_calls: Vec<VirtualCall>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolved_virtual_calls: Vec<ResolvedVirtualCall>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hash_loops: Vec<HashLoop>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub crc_loops: Vec<CrcLoop>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub murmur_loops: Vec<MurmurLoop>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub memory_loops: Vec<MemoryLoop>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ast: Option<ast::FunctionAst>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tokens: Vec<render::Token>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dialect: Option<render::Dialect>,
}

/// A decoded Win64 constructor write of an RTTI-verified vtable address point.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VtableWrite {
    pub store: crate::ir::Source,
    pub address_load: crate::ir::Source,
    pub class_name: String,
    pub object_offset: u32,
    pub table_rva: u32,
    pub locator_rva: u32,
}

/// A Win64 indirect call linked to a declared virtual slot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtualCall {
    pub call: crate::ir::Source,
    pub vptr_load: crate::ir::Source,
    pub slot_load: crate::ir::Source,
    pub receiver_argument: u8,
    pub object_offset: u32,
    pub slot_index: u32,
    /// The selection instruction, when the base adjustment preserves a null receiver.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nullable_base_cast: Option<crate::ir::Source>,
    pub receiver_type: String,
    pub declaring_type: String,
    pub method: String,
    /// The PE RTTI address point for the declared receiver class.
    pub declared_table_rva: u32,
    /// The code pointer stored in that image table's slot.
    pub declared_target_rva: u32,
    /// Evidence rendering of a supported member prototype at this call site.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_call: Option<String>,
}

/// A target proved by a decoded vptr store and a relocation-backed image slot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedVirtualCall {
    pub call: crate::ir::Source,
    pub vptr_load: crate::ir::Source,
    pub slot_load: crate::ir::Source,
    pub vptr_store: crate::ir::Source,
    pub address_load: crate::ir::Source,
    pub receiver_argument: u8,
    pub object_offset: u32,
    pub slot_index: u32,
    pub table_rva: u32,
    pub target_rva: u32,
}

/// Counts transfer statements emitted by the native IR renderer.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlFlowPresentation {
    /// Named gotos, including switch cases and synthetic continuations.
    pub gotos: usize,
    /// Unresolved targets, jumps, continuations, and switch defaults.
    pub unresolved_transfers: usize,
}

/// Evidence for cyclic regions with multiple distinct entries in the decoded CFG.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IrreducibleFlow {
    pub regions: Vec<IrreducibleRegion>,
    pub scan_limited: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IrreducibleRegion {
    pub start_address: u64,
    pub instruction_count: usize,
    pub entries: Vec<IrreducibleEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IrreducibleEntry {
    pub address: u64,
    /// Reachable instructions outside this region that branch or fall here.
    pub predecessors: Vec<u64>,
    pub function_entry: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceLocation {
    pub line: usize,
    pub address: u64,
}

#[derive(Default)]
struct MappedSource {
    text: String,
    line: usize,
    locations: Vec<SourceLocation>,
    control_flow: ControlFlowPresentation,
}

impl MappedSource {
    fn clear(&mut self) {
        self.text.clear();
        self.line = 0;
        self.locations.clear();
        self.control_flow = ControlFlowPresentation::default();
    }

    fn push_line(&mut self, text: &str, address: Option<u64>) {
        self.line += 1;
        if let Some(address) = address {
            self.locations.push(SourceLocation {
                line: self.line,
                address,
            });
        }
        self.text.push_str(text);
        self.text.push('\n');
    }
}

/// Decompile a function's linearly-disassembled instructions.
///
/// `insns` must be in address order (as returned by `disasm::disassemble_*`).
/// `blocks` is the CFG for the same instructions (from `disasm::build_cfg`).
pub fn decompile(name: &str, insns: &[Instruction], blocks: &[BasicBlock]) -> DecompiledFunction {
    let mut warnings: Vec<String> = Vec::new();
    if insns.is_empty() {
        return DecompiledFunction {
            name: name.to_string(),
            source: format!("void {}(void) {{\n    /* empty function */\n}}\n", name),
            warnings: vec!["no instructions to decompile".into()],
            source_locations: Vec::new(),
            control_flow: None,
            irreducible_flow: None,
            predicate_reduction: None,
            dispatcher_reduction: None,
            mba_reduction: None,
            string_recovery: None,
            import_calls: Vec::new(),
            vtable_writes: Vec::new(),
            virtual_calls: Vec::new(),
            resolved_virtual_calls: Vec::new(),
            hash_loops: Vec::new(),
            crc_loops: Vec::new(),
            murmur_loops: Vec::new(),
            memory_loops: Vec::new(),
            ast: None,
            tokens: Vec::new(),
            dialect: None,
        };
    }

    // Build the "labeled address" set: every block start after the first,
    // plus every direct-branch target we observe in the instruction stream.
    let mut labels: HashSet<u64> = HashSet::new();
    for b in blocks.iter().skip(1) {
        labels.insert(b.start);
    }
    let branch_targets: HashSet<u64> = insns
        .iter()
        .filter(|i| i.is_cond_jmp || i.is_jmp)
        .filter_map(|i| i.target)
        .collect();
    labels.extend(&branch_targets);
    let back_edges: HashMap<u64, usize> = insns
        .iter()
        .enumerate()
        .filter_map(|(index, instruction)| {
            let target = instruction.target?;
            (instruction.is_cond_jmp && target < instruction.address).then_some((target, index))
        })
        .collect();

    // Build address → index map for the if-then-triangle scan.
    let addr_to_idx: HashMap<u64, usize> = insns
        .iter()
        .enumerate()
        .map(|(i, insn)| (insn.address, i))
        .collect();

    let mut src = MappedSource::default();
    src.push_line(&format!("void {}(void) {{", name), None);

    // Walk the instruction stream. Every step either emits one line, or
    // collapses a whole `if (cond) { ... }` triangle and skips its body.
    let mut i: usize = 0;
    while i < insns.len() {
        let insn = &insns[i];

        if labels.contains(&insn.address) {
            src.push_line(&format!("L_{:x}:", insn.address), None);
        }

        if let Some(&latch) = back_edges.get(&insn.address)
            && is_post_test_loop(insns, i, latch, &labels)
        {
            src.push_line("    do {", None);
            for body in &insns[i..latch] {
                src.push_line(
                    &format!("        {}", lower_instr(body)),
                    Some(body.address),
                );
            }
            let branch = &insns[latch];
            src.push_line(
                &format!("    }} while ({});", jcc_cond(&branch.mnemonic)),
                Some(branch.address),
            );
            i = latch + 1;
            continue;
        }

        // Try to fold an if-then triangle here.
        if let Some(triangle) = try_fold_if_then(insns, i, &addr_to_idx, &labels, &branch_targets) {
            emit_if_then(&mut src, insns, &triangle);
            i = triangle.after_idx;
            continue;
        }

        // Otherwise emit this one instruction.
        src.push_line(&format!("    {}", lower_instr(insn)), Some(insn.address));
        i += 1;
    }

    src.push_line("}", None);

    // Honest warnings.
    let unknown = insns.iter().filter(|i| lower_is_fallback(i)).count();
    if unknown > 0 {
        warnings.push(format!(
            "{} instructions lowered to `_asm(\"...\")` fallback (unsupported class in the MVP emitter)",
            unknown
        ));
    }
    warnings.push(
        "Lightweight lowering only — no SSA, no memory-SSA, no opaque-predicate reduction. \
         For the full pipeline (structuring, type inference, MBA fold) run \
         `python aletheia.py decompile <path> --rva <RVA>`."
            .into(),
    );

    DecompiledFunction {
        predicate_reduction: None,
        dispatcher_reduction: None,
        mba_reduction: None,
        string_recovery: None,
        import_calls: Vec::new(),
        vtable_writes: Vec::new(),
        virtual_calls: Vec::new(),
        resolved_virtual_calls: Vec::new(),
        hash_loops: Vec::new(),
        crc_loops: Vec::new(),
        murmur_loops: Vec::new(),
        memory_loops: Vec::new(),
        ast: None,
        tokens: Vec::new(),
        dialect: None,
        name: name.to_string(),
        source: src.text,
        warnings,
        source_locations: src.locations,
        control_flow: None,
        irreducible_flow: None,
    }
}

// ---------------------------------------------------------------------------
// If-then triangle detection
// ---------------------------------------------------------------------------

fn is_post_test_loop(
    insns: &[Instruction],
    head: usize,
    latch: usize,
    labels: &HashSet<u64>,
) -> bool {
    let branch = &insns[latch];
    // A comparison in the straight-line body must define the branch's flags.
    // Counter branches and arithmetic flag producers may need different lifting.
    if latch <= head
        || !matches!(insns[latch - 1].mnemonic.as_str(), "cmp" | "test")
        || matches!(jcc_cond(&branch.mnemonic), "_flags.cx_zero" | "_flags.?")
        || insns
            .get(latch + 1)
            .is_none_or(|next| branch.end() != next.address)
    {
        return false;
    }
    (head..latch).all(|index| {
        let instruction = &insns[index];
        !instruction.is_branch()
            && !instruction.is_ret
            && (index == head || !labels.contains(&instruction.address))
            && instruction.end() == insns[index + 1].address
    }) && !labels.contains(&branch.address)
}

/// One recognized `if (cond) { ... }` fold.
struct IfThen {
    /// The JCC instruction's own index in `insns`.
    jcc_idx: usize,
    /// Range of `insns` that form the "then" body (exclusive of the JCC).
    body_start: usize,
    body_end: usize,
    /// Index at which to resume the outer walk (past the body).
    after_idx: usize,
}

fn try_fold_if_then(
    insns: &[Instruction],
    i: usize,
    addr_to_idx: &HashMap<u64, usize>,
    labels: &HashSet<u64>,
    branch_targets: &HashSet<u64>,
) -> Option<IfThen> {
    let jcc = &insns[i];
    if !jcc.is_cond_jmp {
        return None;
    }
    let target = jcc.target?;
    // Target must be inside this function (mapped in the address index) and
    // strictly after the fall-through — i.e. a *forward* branch.
    let target_idx = *addr_to_idx.get(&target)?;
    if target_idx <= i + 1 {
        return None;
    }
    // Body must be a clean linear run: no other label in the middle, and no
    // instruction in the body branches out of the body region (except the
    // last one, which may `jmp` past the target — that's still fine, it just
    // means the outer walk resumes at that jmp's destination).
    for k in (i + 1)..target_idx {
        let insn = &insns[k];
        let a = insn.address;
        if insns[k - 1].end() != a || insn.end() != insns[k + 1].address {
            return None;
        }
        // A CFG block begins at the conditional's fallthrough. An actual
        // branch to that same instruction, including one from the body,
        // would lose its destination if the first body statement were folded.
        let externally_targeted = k == i + 1 && branch_targets.contains(&a);
        if externally_targeted || (k > i + 1 && labels.contains(&a)) {
            return None;
        }
        // Any conditional branch in the body invalidates the triangle
        // shape (would need nested structuring, out of scope).
        if insn.is_cond_jmp {
            return None;
        }
        // An unconditional jmp is OK only if it's the LAST instruction of the
        // body (i.e. right before the target); anything earlier is exotic.
        if insn.is_jmp && k != target_idx - 1 {
            return None;
        }
        // A ret in the middle of the body means we don't fall through to
        // the JCC target — still legal, still a valid if-then, we handle it.
    }
    Some(IfThen {
        jcc_idx: i,
        body_start: i + 1,
        body_end: target_idx,
        after_idx: target_idx,
    })
}

fn emit_if_then(src: &mut MappedSource, insns: &[Instruction], t: &IfThen) {
    // Invert the JCC condition: JCC-to-target means "if COND then skip body";
    // rewritten as "if NOT COND then execute body".
    let jcc = &insns[t.jcc_idx];
    let cond = negate_cond(&jcc.mnemonic);
    src.push_line(&format!("    if ({}) {{", cond), Some(jcc.address));
    for insn in &insns[t.body_start..t.body_end] {
        src.push_line(
            &format!("        {}", lower_instr(insn)),
            Some(insn.address),
        );
    }
    src.push_line("    }", None);
}

// ---------------------------------------------------------------------------
// Per-instruction lowering
// ---------------------------------------------------------------------------

/// Return true if `lower_instr` would fall back to the `_asm(...)` form on
/// this instruction — used only for the summary warning count.
fn lower_is_fallback(insn: &Instruction) -> bool {
    if insn.is_ret || insn.is_call || insn.is_jmp || insn.is_cond_jmp {
        return false;
    }
    let mn = insn.mnemonic.as_str();
    let parts_len = insn
        .op_str
        .split(',')
        .filter(|s| !s.trim().is_empty())
        .count();
    !matches!(
        (mn, parts_len),
        ("mov" | "movsx" | "movzx" | "movsxd" | "lea", 2)
            | (
                "add" | "sub" | "and" | "or" | "xor" | "shl" | "shr" | "sar" | "imul" | "sal",
                2
            )
            | ("inc" | "dec" | "neg" | "not", 1)
            | ("cmp" | "test", 2)
            | ("push" | "pop", 1)
            | ("nop", _)
            | ("xchg", 2)
    )
}

fn lower_instr(insn: &Instruction) -> String {
    let mn = insn.mnemonic.as_str();
    let ops = insn.op_str.as_str();

    if insn.is_ret {
        return "return;".to_string();
    }
    if insn.is_call {
        return match insn.target {
            Some(t) => format!("call(fn_{:x});", t),
            None => format!("call({});", ops),
        };
    }
    if insn.is_cond_jmp {
        let cond = jcc_cond(mn);
        return match insn.target {
            Some(t) => format!("if ({}) goto L_{:x};", cond, t),
            None => format!("if ({}) goto ??;", cond),
        };
    }
    if insn.is_jmp {
        return match insn.target {
            Some(t) => format!("goto L_{:x};", t),
            None => format!("goto {};", ops),
        };
    }

    let parts: Vec<&str> = ops.split(',').map(str::trim).collect();
    match (mn, parts.len()) {
        ("mov" | "movsx" | "movzx" | "movsxd", 2) => format!("{} = {};", parts[0], parts[1]),
        ("lea", 2) => format!("{} = &{};", parts[0], strip_ptr_prefix(parts[1])),
        ("add", 2) => bin_assign(parts[0], "+", parts[1]),
        ("sub", 2) => bin_assign(parts[0], "-", parts[1]),
        ("and", 2) => bin_assign(parts[0], "&", parts[1]),
        ("or", 2) => bin_assign(parts[0], "|", parts[1]),
        ("xor", 2) if parts[0] == parts[1] => format!("{} = 0;", parts[0]),
        ("xor", 2) => bin_assign(parts[0], "^", parts[1]),
        ("shl" | "sal", 2) => bin_assign(parts[0], "<<", parts[1]),
        ("shr", 2) => bin_assign(parts[0], ">>", parts[1]),
        ("sar", 2) => format!("{} = (int64_t){} >> {};", parts[0], parts[0], parts[1]),
        ("imul", 2) => bin_assign(parts[0], "*", parts[1]),
        ("inc", 1) => format!("{} = {} + 1;", parts[0], parts[0]),
        ("dec", 1) => format!("{} = {} - 1;", parts[0], parts[0]),
        ("neg", 1) => format!("{} = -{};", parts[0], parts[0]),
        ("not", 1) => format!("{} = ~{};", parts[0], parts[0]),
        ("cmp", 2) => format!("_flags = cmp({}, {});", parts[0], parts[1]),
        ("test", 2) => format!("_flags = test({}, {});", parts[0], parts[1]),
        ("push", 1) => format!("push({});", parts[0]),
        ("pop", 1) => format!("{} = pop();", parts[0]),
        ("nop", _) => "/* nop */".to_string(),
        ("xchg", 2) => format!("swap(&{}, &{});", parts[0], parts[1]),
        _ => format!("_asm(\"{} {}\");", mn, ops),
    }
}

/// `dst = dst OP src;` — the most common binary arithmetic pattern on x64.
fn bin_assign(dst: &str, op: &str, src: &str) -> String {
    format!("{} = {} {} {};", dst, dst, op, src)
}

/// Strip an x86 memory operand's `qword ptr` / `dword ptr` size prefix,
/// leaving just the `[base + index*scale + disp]` form. Cosmetic only.
fn strip_ptr_prefix(op: &str) -> &str {
    for pfx in &[
        "qword ptr ",
        "dword ptr ",
        "word ptr ",
        "byte ptr ",
        "xmmword ptr ",
        "ymmword ptr ",
        "zmmword ptr ",
        "tbyte ptr ",
    ] {
        if let Some(rest) = op.strip_prefix(pfx) {
            return rest;
        }
    }
    op
}

/// Translate a JCC mnemonic to a C-like condition on `_flags`.
fn jcc_cond(mn: &str) -> &'static str {
    match mn {
        "je" | "jz" => "_flags.eq",
        "jne" | "jnz" => "!_flags.eq",
        "jl" | "jnge" => "_flags.slt",
        "jle" | "jng" => "_flags.sle",
        "jg" | "jnle" => "_flags.sgt",
        "jge" | "jnl" => "_flags.sge",
        "jb" | "jc" | "jnae" => "_flags.ult",
        "jbe" | "jna" => "_flags.ule",
        "ja" | "jnbe" => "_flags.ugt",
        "jae" | "jnb" | "jnc" => "_flags.uge",
        "js" => "_flags.sign",
        "jns" => "!_flags.sign",
        "jo" => "_flags.of",
        "jno" => "!_flags.of",
        "jp" | "jpe" => "_flags.parity",
        "jnp" | "jpo" => "!_flags.parity",
        "jcxz" | "jecxz" | "jrcxz" => "_flags.cx_zero",
        _ => "_flags.?",
    }
}

/// Negation used when we fold `if (JCC-to-target) skip body` into
/// `if (!JCC-condition) execute body`.
fn negate_cond(mn: &str) -> String {
    // Map each mnemonic to its logical inverse.
    let inv = match mn {
        "je" | "jz" => "jne",
        "jne" | "jnz" => "je",
        "jl" | "jnge" => "jge",
        "jle" | "jng" => "jg",
        "jg" | "jnle" => "jle",
        "jge" | "jnl" => "jl",
        "jb" | "jc" | "jnae" => "jae",
        "jbe" | "jna" => "ja",
        "ja" | "jnbe" => "jbe",
        "jae" | "jnb" | "jnc" => "jb",
        "js" => "jns",
        "jns" => "js",
        "jo" => "jno",
        "jno" => "jo",
        "jp" | "jpe" => "jnp",
        "jnp" | "jpo" => "jp",
        _ => return format!("!({})", jcc_cond(mn)),
    };
    jcc_cond(inv).to_string()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disasm::{build_cfg, disassemble_linear};

    #[test]
    fn projection_refusals_keep_the_existing_wire_tag() {
        let legacy = r#"{"code":"unsupported_projection"}"#;
        let decoded: CRefusal = serde_json::from_str(legacy).unwrap();
        assert_eq!(
            decoded,
            CRefusal::UnsupportedProjection {
                stage: ProjectionStage::Unknown,
                address: None,
            }
        );
        assert_eq!(serde_json::to_string(&decoded).unwrap(), legacy);
        let refusal = CRefusal::UnsupportedProjection {
            stage: ProjectionStage::Expression,
            address: Some(0x140001002),
        };
        let value = serde_json::to_value(refusal).unwrap();
        assert_eq!(value["code"], "unsupported_projection");
        assert_eq!(value["stage"], "expression");
        assert_eq!(value["address"], 0x140001002u64);
        assert_eq!(serde_json::from_value::<CRefusal>(value).unwrap(), refusal);
    }

    #[test]
    fn ret_only() {
        // Just `ret` — should decompile to a single-line function.
        let insns = disassemble_linear(&[0xC3], 0x1000, 64);
        let blocks = build_cfg(&insns);
        let out = decompile("f", &insns, &blocks);
        assert!(out.source.contains("return;"), "got:\n{}", out.source);
    }

    #[test]
    fn simple_arith() {
        // mov eax, ebx ; add eax, 1 ; ret
        let bytes = [0x89, 0xD8, 0x83, 0xC0, 0x01, 0xC3];
        let insns = disassemble_linear(&bytes, 0x1000, 64);
        let blocks = build_cfg(&insns);
        let out = decompile("demo", &insns, &blocks);
        assert!(out.source.contains("eax = ebx;"), "got:\n{}", out.source);
        assert!(
            out.source.contains("eax = eax + 1;"),
            "got:\n{}",
            out.source
        );
        assert!(out.source.contains("return;"), "got:\n{}", out.source);
    }

    #[test]
    fn if_then_triangle_folded() {
        // mov eax, ebx      ; 2 bytes
        // cmp eax, 0xA      ; 3 bytes
        // jne L             ; 2 bytes  (jne over the add)
        // add eax, 1        ; 3 bytes
        // L: ret            ; 1 byte
        // Total: 11 bytes. jne is at 0x1005, jumps to 0x100A. Body at 0x1007..0x100A.
        let bytes = [
            0x89, 0xD8, 0x83, 0xF8, 0x0A, 0x75, 0x03, 0x83, 0xC0, 0x01, 0xC3,
        ];
        let insns = disassemble_linear(&bytes, 0x1000, 64);
        let blocks = build_cfg(&insns);
        let out = decompile("demo", &insns, &blocks);
        // jne-around-body should become `if (_flags.eq)` (invert of !eq).
        assert!(
            out.source.contains("if (_flags.eq)"),
            "got:\n{}",
            out.source
        );
        // Body inside the if.
        assert!(
            out.source.contains("eax = eax + 1;"),
            "got:\n{}",
            out.source
        );
        // No stray goto for the folded triangle.
        assert!(!out.source.contains("goto L_"), "got:\n{}", out.source);
        assert_source_line(&out, 0x1005, "if (_flags.eq) {");
        assert_source_line(&out, 0x1007, "eax = eax + 1;");
    }

    #[test]
    fn preserves_triangle_body_label_when_another_branch_enters_it() {
        // jne -> 0x1004; nop; nop; jmp -> 0x1002.
        let insns = disassemble_linear(&[0x75, 0x02, 0x90, 0x90, 0xeb, 0xfc], 0x1000, 64);
        let out = decompile("f", &insns, &build_cfg(&insns));
        assert!(out.source.contains("if (!_flags.eq) goto L_1004;"));
        assert!(out.source.contains("L_1002:"));
    }

    #[test]
    fn comparison_at_back_edge_renders_a_post_test_loop() {
        // add eax,1; cmp eax,ecx; jl 0x1000; ret.
        let bytes = [0x83, 0xc0, 0x01, 0x39, 0xc8, 0x7c, 0xf9, 0xc3];
        let insns = disassemble_linear(&bytes, 0x1000, 64);
        let out = decompile("f", &insns, &build_cfg(&insns));
        assert!(out.source.contains("    do {"));
        assert_source_line(&out, 0x1003, "_flags = cmp(eax, ecx);");
        assert_source_line(&out, 0x1005, "} while (_flags.slt);");
        assert_source_line(&out, 0x1007, "return;");
        assert_eq!(out.source_locations.len(), insns.len());

        let truncated = &insns[..insns.len() - 1];
        let out = decompile("f", truncated, &build_cfg(truncated));
        assert!(out.source.contains("if (_flags.slt) goto L_1000;"));
        assert!(out.source.contains("L_1000:"));
    }

    fn assert_source_line(out: &DecompiledFunction, address: u64, expected: &str) {
        let location = out
            .source_locations
            .iter()
            .find(|location| location.address == address)
            .unwrap();
        assert_eq!(
            out.source.lines().nth(location.line - 1).unwrap().trim(),
            expected,
            "source at {address:#x}:\n{}",
            out.source
        );
    }

    #[test]
    fn call_lowered_to_call_fn() {
        // call rel32 → call(fn_XXXX);
        // Use a simple direct call: E8 xx xx xx xx (5 bytes), targeting +5 (which is past the ret).
        // At 0x1000: E8 00 00 00 00 = call 0x1005; then ret.
        let bytes = [0xE8, 0x00, 0x00, 0x00, 0x00, 0xC3];
        let insns = disassemble_linear(&bytes, 0x1000, 64);
        let blocks = build_cfg(&insns);
        let out = decompile("demo", &insns, &blocks);
        assert!(
            out.source.contains("call(fn_1005);"),
            "got:\n{}",
            out.source
        );
    }

    #[test]
    fn unknown_op_falls_back() {
        // int3 - unlikely to be lowered, should fall back to _asm.
        let insns = disassemble_linear(&[0xCC], 0x1000, 64);
        let blocks = build_cfg(&insns);
        let out = decompile("demo", &insns, &blocks);
        assert!(out.source.contains("_asm(\"int3"), "got:\n{}", out.source);
    }
}
