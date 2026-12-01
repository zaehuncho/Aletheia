//! `ir::Function` as a pass target, and adapters that run the existing
//! `ir::simplify` passes under the manager.
//!
//! The flat IR holds one operation per decoded instruction, so every edit
//! keeps instruction spans: [`FunctionEdit::ReplaceOp`] and
//! [`FunctionEdit::NopOut`] change one operation, [`FunctionEdit::Prune`]
//! drops instructions no path from the entry reaches, and
//! [`FunctionEdit::AddShortcutRead`] records the file bytes a dispatcher
//! shortcut assumes. No new IR field and no schema change is needed.
//!
//! Each adapter diffs the pass's `simplified` function against its input,
//! turns the difference into edits, and checks that applying those edits
//! reproduces `simplified` exactly. The pass's own report becomes the
//! record's payload.

use super::manager::{
    EditError, Pass, PassContext, PassManager, PassOutput, PassTarget, Validator,
};
use super::report::{ChangeEvidence, ChangeKind, PassPayload, ProofMethod, SkipReason, Validation};
use crate::analysis::MAX_INSTRUCTION_COUNT;
use crate::cancellation::{Cancellation, Cancelled};
use crate::indirect::Kind as IndirectKind;
use crate::ir::flow::{Layout, Ssa};
use crate::ir::{Function, Operation, ShortcutReads, Source, Target, simplify};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const PREDICATES_ID: &str = "predicates.constant";
pub const DISPATCHERS_ID: &str = "dispatchers.shortcut";
pub const MBA_ID: &str = "mba.fixed";

/// Edits one [`PassTarget::apply`] call accepts for a function.
pub const MAX_FUNCTION_EDITS: usize = 2 * MAX_INSTRUCTION_COUNT as usize + 1;
/// File reads one dispatcher shortcut may assume.
pub const MAX_SHORTCUT_READS: usize = 64;
const MAX_SKIP_MNEMONICS: usize = 16;
/// Pruned shortcut jumps named in the dispatcher pass's note.
const MAX_NOTED_JUMPS: usize = 8;

const GRAPH_MESSAGE: &str =
    "The reachable function has calls, unsupported effects, or unresolved control flow.";
const MBA_FLOW_MESSAGE: &str = "Unresolved control flow limits expression proofs.";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FunctionEdit {
    /// Replace the operation of the instruction at `va`, keeping its span.
    ReplaceOp { va: u64, operation: Operation },
    /// Make the instruction at `va` a no-op, keeping its span.
    NopOut { va: u64 },
    /// After all other edits, drop instructions with no path from the entry,
    /// with their jump tables, indirect targets, and shortcut reads. Removes
    /// nothing when a reachable instruction has an unresolved successor or is
    /// an indirect call without a proved target.
    Prune,
    /// Record the file bytes a direct hop assumes in place of the dispatcher.
    AddShortcutRead { reads: ShortcutReads },
}

impl PassTarget for Function {
    type Edit = FunctionEdit;

    fn apply(&self, edits: &[FunctionEdit]) -> Result<Self, EditError> {
        if edits.len() > MAX_FUNCTION_EDITS {
            return Err(EditError::TooManyEdits(MAX_FUNCTION_EDITS));
        }
        check_shape(self)?;
        let mut result = self.clone();
        let mut prune = false;
        for edit in edits {
            match edit {
                FunctionEdit::ReplaceOp { va, operation } => {
                    let index = instruction_index(&result, *va)?;
                    result.instructions[index].operation = operation.clone();
                }
                FunctionEdit::NopOut { va } => {
                    let index = instruction_index(&result, *va)?;
                    result.instructions[index].operation = Operation::Nop;
                }
                FunctionEdit::Prune => prune = true,
                FunctionEdit::AddShortcutRead { reads } => {
                    if reads.reads.len() > MAX_SHORTCUT_READS {
                        return Err(EditError::TooManyShortcutReads(reads.jump_va));
                    }
                    instruction_index(&result, reads.jump_va)?;
                    match result
                        .shortcut_reads
                        .binary_search_by_key(&reads.jump_va, |item| item.jump_va)
                    {
                        Ok(_) => return Err(EditError::DuplicateShortcut(reads.jump_va)),
                        Err(position) => result.shortcut_reads.insert(position, reads.clone()),
                    }
                }
            }
        }
        if prune {
            prune_unreachable(&mut result)?;
        }
        Ok(result)
    }

    fn removed(&self, after: &Self) -> Vec<Source> {
        self.instructions
            .iter()
            .filter(|instruction| {
                after
                    .instructions
                    .binary_search_by_key(&instruction.source.va, |kept| kept.source.va)
                    .is_err()
            })
            .map(|instruction| instruction.source)
            .collect()
    }
}

fn check_shape(function: &Function) -> Result<(), EditError> {
    if !crate::ir::supports_schema(function.schema_version) {
        return Err(EditError::UnsupportedSchema(function.schema_version));
    }
    if function.instructions.len() > MAX_INSTRUCTION_COUNT as usize {
        return Err(EditError::TooLarge(MAX_INSTRUCTION_COUNT as usize));
    }
    if function
        .instructions
        .windows(2)
        .any(|pair| pair[0].source.va >= pair[1].source.va)
    {
        return Err(EditError::Invalid(
            "instructions are not sorted by unique address",
        ));
    }
    if function
        .shortcut_reads
        .windows(2)
        .any(|pair| pair[0].jump_va >= pair[1].jump_va)
    {
        return Err(EditError::Invalid(
            "shortcut reads are not sorted by unique jump address",
        ));
    }
    Ok(())
}

fn instruction_index(function: &Function, va: u64) -> Result<usize, EditError> {
    function
        .instructions
        .binary_search_by_key(&va, |instruction| instruction.source.va)
        .map_err(|_| EditError::MissingInstruction(va))
}

/// Recomputes reachability over `flow::Layout` with an explicit worklist.
/// Direct calls, and indirect calls with a proved call target, to
/// instructions of the function are roots too. Any reachable unresolved
/// successor (an `Unknown` operation, an unproved indirect jump, or an
/// indirect call without a call-target proof) could reach any instruction, so
/// nothing is removed then.
fn prune_unreachable(function: &mut Function) -> Result<(), EditError> {
    let Ok(layout) = Layout::new(function, Cancellation::NEVER) else {
        return Err(EditError::Invalid("layout construction was canceled"));
    };
    let entry = layout
        .index(function.entry_va)
        .ok_or(EditError::MissingEntry(function.entry_va))?;
    let mut reachable = vec![false; function.instructions.len()];
    reachable[entry] = true;
    let mut work = vec![entry];
    while let Some(index) = work.pop() {
        let instruction = &function.instructions[index];
        if function.successors(instruction).unresolved {
            return Ok(());
        }
        let call = match instruction.operation {
            Operation::Call {
                target: Target::Direct { va },
                ..
            } => layout.index(va),
            Operation::Call {
                target: Target::Indirect { .. },
                ..
            } => match function.indirect_target(instruction.source.va) {
                Some(proof) if proof.kind == IndirectKind::Call => layout.index(proof.target_va),
                _ => return Ok(()),
            },
            _ => None,
        };
        for &next in layout.successors(index).iter().chain(call.as_ref()) {
            if !reachable[next] {
                reachable[next] = true;
                work.push(next);
            }
        }
    }
    drop(layout);
    let mut index = 0;
    function.instructions.retain(|_| {
        let keep = reachable[index];
        index += 1;
        keep
    });
    let live = |instructions: &[crate::ir::Instruction], va: u64| {
        instructions
            .binary_search_by_key(&va, |instruction| instruction.source.va)
            .is_ok()
    };
    let instructions = &function.instructions;
    function
        .jump_tables
        .retain(|table| live(instructions, table.dispatch_va));
    function
        .indirect_targets
        .retain(|target| live(instructions, target.source_va));
    function
        .shortcut_reads
        .retain(|reads| live(instructions, reads.jump_va));
    Ok(())
}

/// The edits that turn `input` into `simplified`, with the edit position of
/// each replaced operation and added shortcut by VA.
struct Diff {
    edits: Vec<FunctionEdit>,
    replaced: BTreeMap<u64, u32>,
    shortcuts: BTreeMap<u64, u32>,
}

impl Diff {
    fn new(input: &Function, simplified: &Function) -> Option<Self> {
        let mut diff = Self {
            edits: Vec::new(),
            replaced: BTreeMap::new(),
            shortcuts: BTreeMap::new(),
        };
        for instruction in &simplified.instructions {
            let index = instruction_index(input, instruction.source.va).ok()?;
            let before = &input.instructions[index];
            if before.source != instruction.source {
                return None;
            }
            if before.operation != instruction.operation {
                diff.replaced
                    .insert(instruction.source.va, diff.edits.len() as u32);
                diff.edits.push(FunctionEdit::ReplaceOp {
                    va: instruction.source.va,
                    operation: instruction.operation.clone(),
                });
            }
        }
        for reads in &simplified.shortcut_reads {
            match input
                .shortcut_reads
                .binary_search_by_key(&reads.jump_va, |item| item.jump_va)
            {
                Ok(index) if input.shortcut_reads[index] == *reads => {}
                Ok(_) => return None,
                Err(_) => {
                    diff.shortcuts
                        .insert(reads.jump_va, diff.edits.len() as u32);
                    diff.edits.push(FunctionEdit::AddShortcutRead {
                        reads: reads.clone(),
                    });
                }
            }
        }
        if simplified.instructions.len() != input.instructions.len() {
            diff.edits.push(FunctionEdit::Prune);
        }
        (input.apply(&diff.edits).ok()? == *simplified).then_some(diff)
    }
}

fn constructive() -> Validation {
    Validation::Proved {
        method: ProofMethod::Constructive,
    }
}

/// The serde name of a unit enum value, such as `zero_and_operand`.
fn serde_name<T: Serialize>(value: &T) -> String {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(name)) => name,
        _ => "unknown".into(),
    }
}

fn unique_sources(sources: impl IntoIterator<Item = Source>) -> Vec<Source> {
    let mut seen = BTreeSet::new();
    sources
        .into_iter()
        .filter(|source| seen.insert(source.va))
        .collect()
}

fn unrepresentable(payload: PassPayload) -> PassOutput<Function> {
    let reason = SkipReason::Unrepresentable;
    PassOutput::skipped(reason.clone(), reason.message(), payload)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Gates {
    Predicates,
    Dispatchers,
}

/// The static gates of `simplify::graph_layout`, as coded reasons with the
/// same messages.
fn static_gates(function: &Function, gates: Gates) -> Result<(), SkipReason> {
    if !crate::ir::supports_schema(function.schema_version)
        || function.instructions.len() > MAX_INSTRUCTION_COUNT as usize
        || function
            .instructions
            .iter()
            .any(|item| item.source.byte_len == 0 || item.source.next_va().is_none())
    {
        return Err(SkipReason::UnsupportedIr);
    }
    if function.seh.is_some() || function.cxx_eh.is_some() {
        return Err(SkipReason::ExceptionEdges);
    }
    if gates == Gates::Predicates
        && (!function.jump_tables.is_empty() || !function.indirect_targets.is_empty())
    {
        return Err(SkipReason::IndirectFlow);
    }
    boundaries(function, Cancellation::NEVER).unwrap_or(Ok(()))
}

fn boundaries(
    function: &Function,
    cancel: Cancellation<'_>,
) -> Result<Result<(), SkipReason>, Cancelled> {
    let layout = Layout::new(function, cancel)?;
    Ok(if layout.overlapping {
        Err(SkipReason::OverlappingDecodings)
    } else if layout.index(function.entry_va).is_none() {
        Err(SkipReason::UnverifiedEntry)
    } else {
        Ok(())
    })
}

/// Codes a legacy free-text skip. Graph errors are classified on the input
/// function: reachable `Unknown` operations first, then calls the pass
/// refuses, then unresolved flow.
fn legacy_skip(
    function: &Function,
    message: &str,
    gates: Gates,
    cancel: Cancellation<'_>,
) -> Result<SkipReason, Cancelled> {
    Ok(match message {
        "Unsupported IR version or instruction span." => SkipReason::UnsupportedIr,
        "This pass requires control flow without exception edges."
        | "Exception edges limit expression proofs." => SkipReason::ExceptionEdges,
        "This pass requires direct control flow." => SkipReason::IndirectFlow,
        "Function entry or instruction boundaries could not be verified." => {
            match boundaries(function, cancel)? {
                Err(reason) => reason,
                Ok(()) => SkipReason::UnverifiedEntry,
            }
        }
        GRAPH_MESSAGE | MBA_FLOW_MESSAGE => graph_reason(function, gates, cancel)?,
        other => SkipReason::Other {
            message: other.into(),
        },
    })
}

fn graph_reason(
    function: &Function,
    gates: Gates,
    cancel: Cancellation<'_>,
) -> Result<SkipReason, Cancelled> {
    if function.instructions.len() > MAX_INSTRUCTION_COUNT as usize {
        return Ok(SkipReason::UnsupportedIr);
    }
    let layout = Layout::new(function, cancel)?;
    let reach = Ssa::build(&layout, cancel)?;
    let code = match (function.instructions.first(), function.instructions.last()) {
        (Some(first), Some(last)) => first.source.va..last.source.next_va().unwrap_or(u64::MAX),
        _ => 0..0,
    };
    let (mut unknown, mut first_unknown, mut mnemonics) = (0_u32, None, BTreeSet::new());
    let (mut calls, mut first_call) = (0_u32, None);
    for (index, instruction) in function.instructions.iter().enumerate() {
        if index % 256 == 0 {
            cancel.check()?;
        }
        if reach.flags(index).is_none() {
            continue;
        }
        let va = instruction.source.va;
        match &instruction.operation {
            Operation::Unknown { mnemonic, .. } => {
                unknown += 1;
                first_unknown.get_or_insert(va);
                if mnemonics.len() < MAX_SKIP_MNEMONICS {
                    mnemonics.insert(mnemonic.chars().take(32).collect::<String>());
                }
            }
            Operation::Call { target, return_va } => {
                let refused = match (gates, target) {
                    (Gates::Predicates, Target::Direct { va: callee }) => {
                        code.contains(callee) || instruction.source.next_va() != Some(*return_va)
                    }
                    _ => true,
                };
                if refused {
                    calls += 1;
                    first_call.get_or_insert(va);
                }
            }
            _ => {}
        }
    }
    Ok(match (first_unknown, first_call) {
        (Some(first_va), _) => SkipReason::UnknownEffects {
            count: unknown,
            first_va,
            mnemonics: mnemonics.into_iter().collect(),
        },
        (None, Some(first_va)) => SkipReason::CallsInGraph {
            count: calls,
            first_va,
        },
        (None, None) => SkipReason::UnresolvedFlow,
    })
}

/// `simplify::opaque_predicates`: branches whose flags are proved constant
/// become jumps, and code only they reached is pruned.
#[derive(Debug, Default, Clone, Copy)]
pub struct OpaquePredicates;

impl Pass<Function> for OpaquePredicates {
    fn id(&self) -> &'static str {
        PREDICATES_ID
    }

    fn version(&self) -> u32 {
        1
    }

    fn preconditions(&self, target: &Function) -> Result<(), SkipReason> {
        static_gates(target, Gates::Predicates)
    }

    fn run(
        &self,
        target: &Function,
        _: &mut PassContext<'_>,
        cancel: Cancellation<'_>,
    ) -> Result<PassOutput<Function>, Cancelled> {
        let reduction = simplify::opaque_predicates(target, cancel)?;
        let report = reduction.report;
        if let Some(message) = report.skipped.clone() {
            let reason = legacy_skip(target, &message, Gates::Predicates, cancel)?;
            return Ok(PassOutput::skipped(
                reason,
                message,
                PassPayload::Predicates { report },
            ));
        }
        let Some(simplified) = reduction.simplified else {
            return Ok(PassOutput::unchanged(PassPayload::Predicates { report }));
        };
        let Some(diff) = Diff::new(target, &simplified) else {
            return Ok(unrepresentable(PassPayload::Predicates { report }));
        };
        let mut evidence = Vec::with_capacity(report.changes.len());
        for change in &report.changes {
            let Some(&edit) = diff.replaced.get(&change.branch.va) else {
                return Ok(unrepresentable(PassPayload::Predicates { report }));
            };
            evidence.push(ChangeEvidence {
                kind: ChangeKind::BranchResolved,
                sources: unique_sources([change.branch, change.producer]),
                rule: format!("predicates.{}", serde_name(&change.rule)),
                validation: constructive(),
                depends_on: Vec::new(),
                edits: vec![edit],
            });
        }
        Ok(PassOutput {
            edits: diff.edits,
            evidence,
            payload: PassPayload::Predicates { report },
            skipped: None,
        })
    }
}

/// `simplify::dispatchers`: direct jumps with a constant dispatcher state go
/// straight to their case.
///
/// A shortcut whose own jump the other shortcuts leave unreachable (a dead
/// case block) is pruned with that jump, so it gets no edit: the jump keeps
/// its operation, the manager reports it as removed code, and a note names
/// it. Rewriting it instead could leave an unguarded hop live in a bisected
/// subset, because the legacy result drops that jump's shortcut reads along
/// with the jump.
#[derive(Debug, Default, Clone, Copy)]
pub struct DispatcherShortcuts;

impl Pass<Function> for DispatcherShortcuts {
    fn id(&self) -> &'static str {
        DISPATCHERS_ID
    }

    fn version(&self) -> u32 {
        1
    }

    fn preconditions(&self, target: &Function) -> Result<(), SkipReason> {
        static_gates(target, Gates::Dispatchers)
    }

    fn run(
        &self,
        target: &Function,
        ctx: &mut PassContext<'_>,
        cancel: Cancellation<'_>,
    ) -> Result<PassOutput<Function>, Cancelled> {
        let reduction = simplify::dispatchers(target, cancel)?;
        let report = reduction.report;
        if let Some(message) = report.skipped.clone() {
            let reason = legacy_skip(target, &message, Gates::Dispatchers, cancel)?;
            return Ok(PassOutput::skipped(
                reason,
                message,
                PassPayload::Dispatchers { report },
            ));
        }
        let Some(simplified) = reduction.simplified else {
            return Ok(PassOutput::unchanged(PassPayload::Dispatchers { report }));
        };
        let Some(diff) = Diff::new(target, &simplified) else {
            return Ok(unrepresentable(PassPayload::Dispatchers { report }));
        };
        let mut evidence = Vec::with_capacity(report.changes.len());
        let (mut pruned_jumps, mut pruned_count) = (Vec::new(), 0_usize);
        for change in &report.changes {
            let Some(&edit) = diff.replaced.get(&change.jump.va) else {
                let va = change.jump.va;
                if instruction_index(&simplified, va).is_err()
                    && instruction_index(target, va).is_ok()
                {
                    pruned_count += 1;
                    if pruned_jumps.len() < MAX_NOTED_JUMPS {
                        pruned_jumps.push(format!("{va:#x}"));
                    }
                    continue;
                }
                return Ok(unrepresentable(PassPayload::Dispatchers { report }));
            };
            let form = if change.table.is_some() {
                "guarded_table"
            } else if change.indirect.is_some() {
                "fixed_indirect"
            } else {
                "chain"
            };
            evidence.push(ChangeEvidence {
                kind: ChangeKind::DispatcherShortcut,
                sources: unique_sources(
                    std::iter::once(change.jump).chain(change.bypassed.iter().copied()),
                ),
                rule: format!("dispatchers.{form}"),
                validation: constructive(),
                depends_on: Vec::new(),
                edits: std::iter::once(edit)
                    .chain(diff.shortcuts.get(&change.jump.va).copied())
                    .collect(),
            });
        }
        if pruned_count > 0 {
            let more = pruned_count - pruned_jumps.len();
            ctx.note(&format!(
                "{pruned_count} shortcut(s) not applied because the other shortcuts leave their jumps unreachable, so the jumps are removed: {}{}.",
                pruned_jumps.join(", "),
                if more > 0 {
                    format!(" and {more} more")
                } else {
                    String::new()
                }
            ));
        }
        Ok(PassOutput {
            edits: diff.edits,
            evidence,
            payload: PassPayload::Dispatchers { report },
            skipped: None,
        })
    }
}

/// `simplify::mixed_boolean_arithmetic`: the ten fixed identities, reported
/// as annotations. The instruction stream is unchanged.
#[derive(Debug, Default, Clone, Copy)]
pub struct FixedMba;

impl Pass<Function> for FixedMba {
    fn id(&self) -> &'static str {
        MBA_ID
    }

    fn version(&self) -> u32 {
        1
    }

    /// The pass applies its own gates so that its skip messages stay exact.
    fn preconditions(&self, _: &Function) -> Result<(), SkipReason> {
        Ok(())
    }

    fn run(
        &self,
        target: &Function,
        _: &mut PassContext<'_>,
        cancel: Cancellation<'_>,
    ) -> Result<PassOutput<Function>, Cancelled> {
        let report = simplify::mixed_boolean_arithmetic(target, cancel)?;
        if let Some(message) = report.skipped.clone() {
            let reason = legacy_skip(target, &message, Gates::Dispatchers, cancel)?;
            return Ok(PassOutput::skipped(
                reason,
                message,
                PassPayload::Mba { report },
            ));
        }
        let evidence = report
            .changes
            .iter()
            .map(|change| ChangeEvidence {
                kind: ChangeKind::ExpressionAnnotated,
                sources: unique_sources(
                    std::iter::once(change.source).chain(change.contributors.iter().copied()),
                ),
                rule: format!("mba.{}", serde_name(&change.rule)),
                validation: constructive(),
                depends_on: Vec::new(),
                edits: Vec::new(),
            })
            .collect();
        Ok(PassOutput {
            edits: Vec::new(),
            evidence,
            payload: PassPayload::Mba { report },
            skipped: None,
        })
    }
}

/// The built-in native passes, registered under their stable ids.
pub fn native_passes() -> Vec<Box<dyn Pass<Function>>> {
    vec![
        Box::new(DispatcherShortcuts),
        Box::new(OpaquePredicates),
        Box::new(FixedMba),
    ]
}

impl PassManager<Function> {
    /// A manager with every built-in native pass.
    pub fn native(validator: Box<dyn Validator<Function>>) -> Self {
        let mut manager = Self::new(validator);
        for pass in native_passes() {
            manager
                .register(pass)
                .expect("built-in pass ids are distinct");
        }
        manager
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::{SnapshotRead, Width};

    const ENTRY: u64 = 0x1400_01000;

    fn lift(bytes: &[u8]) -> Function {
        let decoded = crate::disasm::disassemble_linear(bytes, ENTRY, 64);
        crate::ir::lift_function(
            Some(0x1400_00000),
            ENTRY,
            &decoded,
            Vec::new(),
            Cancellation::NEVER,
        )
        .unwrap()
    }

    fn run(pass: &dyn Pass<Function>, function: &Function) -> PassOutput<Function> {
        let parameters = BTreeMap::new();
        let mut ctx = PassContext::new(1, &parameters, &[]);
        pass.run(function, &mut ctx, Cancellation::NEVER).unwrap()
    }

    #[test]
    fn predicate_edits_reproduce_the_simplified_function() {
        // mov eax,-8; cdq; mov ecx,2; idiv ecx; cmp edx,0; jne trap; ret; trap: int3
        let function = lift(&[
            0xb8, 0xf8, 0xff, 0xff, 0xff, 0x99, 0xb9, 2, 0, 0, 0, 0xf7, 0xf9, 0x83, 0xfa, 0, 0x75,
            1, 0xc3, 0xcc,
        ]);
        let expected = simplify::opaque_predicates(&function, Cancellation::NEVER)
            .unwrap()
            .simplified
            .unwrap();
        let output = run(&OpaquePredicates, &function);
        assert_eq!(
            output.edits,
            [
                FunctionEdit::ReplaceOp {
                    va: ENTRY + 16,
                    operation: Operation::Jump {
                        target: Target::Direct { va: ENTRY + 18 }
                    }
                },
                FunctionEdit::Prune
            ]
        );
        assert_eq!(function.apply(&output.edits).unwrap(), expected);
        assert_eq!(function.removed(&expected)[0].va, ENTRY + 19);
        let [change] = output.evidence.as_slice() else {
            panic!("{:#?}", output.evidence)
        };
        assert_eq!(change.rule, "predicates.constant_signed_division");
        assert_eq!(change.edits, [0]);
        assert_eq!(
            change.sources.iter().map(|s| s.va).collect::<Vec<_>>(),
            [ENTRY + 16, ENTRY + 13]
        );
    }

    #[test]
    fn dispatcher_edits_reproduce_the_simplified_function() {
        // The `flattened_leaf` shape from tests/fixtures/ir_dispatchers.asm.
        let function = lift(&[
            0x31, 0xc0, // xor eax, eax
            0x41, 0xb8, 1, 0, 0, 0, // mov r8d, 1
            0xeb, 0x00, // jmp dispatch
            0x41, 0x83, 0xf8, 1, 0x74, 0x11, // dispatch: cmp r8d, 1; je first
            0x41, 0x83, 0xf8, 2, 0x75, 0x15, // cmp r8d, 2; jne done
            0x83, 0xc0, 7, // second: add eax, 7
            0x41, 0xb8, 3, 0, 0, 0, // mov r8d, 3
            0xeb, 0xe9, // jmp dispatch
            0x01, 0xc8, // first: add eax, ecx
            0x41, 0xb8, 2, 0, 0, 0, // mov r8d, 2
            0xeb, 0xdf, // jmp dispatch
            0x35, 0x78, 0x56, 0x34, 0x12, // done: xor eax, 0x12345678
            0xc3,
        ]);
        let expected = simplify::dispatchers(&function, Cancellation::NEVER).unwrap();
        assert_eq!(expected.report.changes.len(), 3, "{:#?}", expected.report);
        let output = run(&DispatcherShortcuts, &function);
        assert_eq!(output.evidence.len(), 3);
        assert!(
            output
                .evidence
                .iter()
                .all(|change| change.rule == "dispatchers.chain")
        );
        assert_eq!(output.edits.last(), Some(&FunctionEdit::Prune));
        assert_eq!(
            function.apply(&output.edits).unwrap(),
            expected.simplified.unwrap()
        );
    }

    #[test]
    fn apply_checks_every_edit_before_returning() {
        // cmp ecx,ecx; jne dead; mov eax,ecx; ret; dead: mov eax,0xdead; ret
        let function = lift(&[
            0x39, 0xc9, 0x75, 0x03, 0x89, 0xc8, 0xc3, 0xb8, 0xad, 0xde, 0, 0, 0xc3,
        ]);
        assert_eq!(
            function.apply(&[FunctionEdit::NopOut { va: ENTRY + 1 }]),
            Err(EditError::MissingInstruction(ENTRY + 1))
        );
        let nop = function
            .apply(&[FunctionEdit::NopOut { va: ENTRY }])
            .unwrap();
        assert_eq!(nop.instructions[0].operation, Operation::Nop);
        assert_eq!(nop.instructions.len(), function.instructions.len());

        let reads = ShortcutReads {
            jump_va: ENTRY + 2,
            reads: vec![SnapshotRead {
                va: 0x1400_02000,
                width: Width::W32,
                bits: 7,
            }],
        };
        let added = function
            .apply(&[FunctionEdit::AddShortcutRead {
                reads: reads.clone(),
            }])
            .unwrap();
        assert_eq!(added.shortcut_reads, std::slice::from_ref(&reads));
        assert_eq!(
            added.apply(&[FunctionEdit::AddShortcutRead {
                reads: reads.clone()
            }]),
            Err(EditError::DuplicateShortcut(ENTRY + 2))
        );
        let too_many = ShortcutReads {
            reads: vec![reads.reads[0]; MAX_SHORTCUT_READS + 1],
            ..reads
        };
        assert_eq!(
            function.apply(&[FunctionEdit::AddShortcutRead { reads: too_many }]),
            Err(EditError::TooManyShortcutReads(ENTRY + 2))
        );

        // Prune runs after the other edits, wherever it appears.
        let folded = function
            .apply(&[
                FunctionEdit::Prune,
                FunctionEdit::ReplaceOp {
                    va: ENTRY + 2,
                    operation: Operation::Jump {
                        target: Target::Direct { va: ENTRY + 4 },
                    },
                },
            ])
            .unwrap();
        assert_eq!(
            folded
                .instructions
                .iter()
                .map(|i| i.source.va - ENTRY)
                .collect::<Vec<_>>(),
            [0, 2, 4, 6]
        );
        assert_eq!(
            function
                .removed(&folded)
                .iter()
                .map(|s| s.va - ENTRY)
                .collect::<Vec<_>>(),
            [7, 12]
        );

        let mut unsorted = function.clone();
        unsorted.instructions.swap(0, 1);
        assert!(matches!(unsorted.apply(&[]), Err(EditError::Invalid(_))));
        let mut missing_entry = function.clone();
        missing_entry.entry_va = ENTRY + 1;
        assert_eq!(
            missing_entry.apply(&[FunctionEdit::Prune]),
            Err(EditError::MissingEntry(ENTRY + 1))
        );
    }

    #[test]
    fn prune_keeps_everything_behind_an_unresolved_successor() {
        // test ecx,ecx; jz skip; int3; skip: ret; mov eax,1; ret
        let function = lift(&[0x85, 0xc9, 0x74, 0x01, 0xcc, 0xc3, 0xb8, 1, 0, 0, 0, 0xc3]);
        assert!(matches!(
            function.instructions[2].operation,
            Operation::Unknown { .. }
        ));
        let kept = function.apply(&[FunctionEdit::Prune]).unwrap();
        assert_eq!(kept, function);

        // A direct call to an instruction of the function keeps its target.
        // call inner; ret; inner: xor eax,eax; ret
        let function = lift(&[0xe8, 0x01, 0, 0, 0, 0xc3, 0x31, 0xc0, 0xc3]);
        let pruned = function.apply(&[FunctionEdit::Prune]).unwrap();
        assert_eq!(pruned.instructions.len(), 4);
        // Replacing the call with a return leaves `inner` unreachable.
        let returned = function
            .apply(&[
                FunctionEdit::ReplaceOp {
                    va: ENTRY,
                    operation: Operation::Return { stack_adjust: 0 },
                },
                FunctionEdit::Prune,
            ])
            .unwrap();
        assert_eq!(returned.instructions.len(), 1);
    }

    fn offsets(sources: impl IntoIterator<Item = Source>) -> Vec<u64> {
        sources
            .into_iter()
            .map(|source| source.va - ENTRY)
            .collect()
    }

    fn kept(function: &Function) -> Vec<u64> {
        offsets(function.instructions.iter().map(|i| i.source))
    }

    #[test]
    fn prune_keeps_everything_behind_an_unproved_indirect_call() {
        // lea rax,[rip+3]; call rax; ret; inner: xor eax,eax; ret
        let function = lift(&[
            0x48, 0x8d, 0x05, 3, 0, 0, 0, 0xff, 0xd0, 0xc3, 0x31, 0xc0, 0xc3,
        ]);
        assert!(matches!(
            function.instructions[1].operation,
            Operation::Call {
                target: Target::Indirect { .. },
                ..
            }
        ));
        // Only the call reaches `inner`, and nothing proves where it goes.
        assert_eq!(function.apply(&[FunctionEdit::Prune]).unwrap(), function);

        let with_proof = |target_va, kind| {
            let mut proved = function.clone();
            proved
                .indirect_targets
                .push(crate::indirect::IndirectTarget {
                    source_va: ENTRY + 7,
                    target_va,
                    kind,
                    definitions: Vec::new(),
                    pointer_slots: Vec::new(),
                });
            proved
        };
        // A proved target inside the function is a root, like a direct call's.
        let inside = with_proof(ENTRY + 10, crate::indirect::Kind::Call);
        assert_eq!(inside.apply(&[FunctionEdit::Prune]).unwrap(), inside);
        // A jump proof at a call site proves nothing about the call.
        let mismatched = with_proof(0x1400_05000, crate::indirect::Kind::Jump);
        assert_eq!(
            mismatched.apply(&[FunctionEdit::Prune]).unwrap(),
            mismatched
        );
        // A call proved to leave the function leaves `inner` unreachable.
        let outside = with_proof(0x1400_05000, crate::indirect::Kind::Call);
        let pruned = outside.apply(&[FunctionEdit::Prune]).unwrap();
        assert_eq!(kept(&pruned), [0, 7, 9]);
        assert_eq!(offsets(outside.removed(&pruned)), [10, 12]);
    }

    /// `flattened_leaf` with a case that no route produces (state 4). Every
    /// jump into the dispatcher gets a shortcut, so the dead case, its own
    /// shortcut jump included, is pruned.
    const DEAD_CASE: [u8; 63] = [
        0x31, 0xc0, // +0  xor eax, eax
        0x41, 0xb8, 1, 0, 0, 0, // +2  mov r8d, 1
        0xeb, 0x00, // +8  jmp dispatch
        0x41, 0x83, 0xf8, 1, 0x74, 0x17, // +10 dispatch: cmp r8d, 1; je first
        0x41, 0x83, 0xf8, 4, 0x74, 0x1b, // +16 cmp r8d, 4; je dead
        0x41, 0x83, 0xf8, 2, 0x75, 0x1d, // +22 cmp r8d, 2; jne done
        0x83, 0xc0, 7, // +28 second: add eax, 7
        0x41, 0xb8, 3, 0, 0, 0, // +31 mov r8d, 3
        0xeb, 0xe3, // +37 jmp dispatch
        0x01, 0xc8, // +39 first: add eax, ecx
        0x41, 0xb8, 2, 0, 0, 0, // +41 mov r8d, 2
        0xeb, 0xd9, // +47 jmp dispatch
        0x41, 0xb8, 3, 0, 0, 0, // +49 dead: mov r8d, 3
        0xeb, 0xd1, // +55 jmp dispatch
        0x35, 0x78, 0x56, 0x34, 0x12, // +57 done: xor eax, 0x12345678
        0xc3, // +62 ret
    ];

    #[test]
    fn a_shortcut_on_a_pruned_jump_does_not_block_the_others() {
        let function = lift(&DEAD_CASE);
        let legacy = simplify::dispatchers(&function, Cancellation::NEVER).unwrap();
        assert_eq!(
            offsets(legacy.report.changes.iter().map(|change| change.jump)),
            [8, 37, 47, 55]
        );
        let expected = legacy.simplified.unwrap();
        let removed = [10, 14, 16, 20, 22, 26, 49, 55];
        assert_eq!(offsets(function.removed(&expected)), removed);

        let output = run(&DispatcherShortcuts, &function);
        assert_eq!(output.skipped, None);
        assert_eq!(function.apply(&output.edits).unwrap(), expected);
        // The pruned jump at +55 needs no edit: it keeps its operation and is
        // removed with the dead case.
        assert_eq!(
            offsets(output.evidence.iter().map(|change| change.sources[0])),
            [8, 37, 47]
        );

        let outcome = PassManager::native(Box::new(super::super::NoValidator))
            .run(
                &function,
                &super::super::PipelineSpec::new(&[DISPATCHERS_ID]),
                Cancellation::NEVER,
            )
            .unwrap();
        assert_eq!(outcome.normalized, expected);
        let record = &outcome.report.records[0];
        assert_eq!(record.outcome, super::super::PassOutcome::Applied);
        let removal = record.changes.last().unwrap();
        assert_eq!(removal.kind, ChangeKind::UnreachableRemoved);
        assert_eq!(offsets(removal.sources.iter().copied()), removed);
        assert_eq!(record.notes.len(), 1);
        assert!(
            record.notes[0].contains(&format!("{:#x}", ENTRY + 55)),
            "{:?}",
            record.notes
        );
    }

    #[test]
    fn graph_skips_are_coded_with_the_legacy_message() {
        // cmp ecx,ecx; jne trap; ret; trap: int3
        let function = lift(&[0x39, 0xc9, 0x75, 0x01, 0xc3, 0xcc]);
        let output = run(&DispatcherShortcuts, &function);
        let skipped = output.skipped.unwrap();
        assert_eq!(
            skipped.reason,
            SkipReason::UnknownEffects {
                count: 1,
                first_va: ENTRY + 5,
                mnemonics: vec!["int3".into()],
            }
        );
        assert_eq!(skipped.message, skipped.reason.message());
        assert!(matches!(output.payload, PassPayload::Dispatchers { .. }));

        // call external; ret
        let calls = lift(&[0xe8, 0, 0x10, 0, 0, 0xc3]);
        assert_eq!(
            run(&DispatcherShortcuts, &calls).skipped.unwrap().reason,
            SkipReason::CallsInGraph {
                count: 1,
                first_va: ENTRY
            }
        );

        let mut table = function.clone();
        table
            .indirect_targets
            .push(crate::indirect::IndirectTarget {
                source_va: ENTRY,
                target_va: ENTRY,
                kind: crate::indirect::Kind::Jump,
                definitions: Vec::new(),
                pointer_slots: Vec::new(),
            });
        assert_eq!(
            OpaquePredicates.preconditions(&table),
            Err(SkipReason::IndirectFlow)
        );
        let mut overlapping = function.clone();
        overlapping.instructions[0].source.byte_len = 3;
        assert_eq!(
            OpaquePredicates.preconditions(&overlapping),
            Err(SkipReason::OverlappingDecodings)
        );
    }

    #[test]
    fn mba_is_annotation_only() {
        // mov eax,ecx; not eax; add eax,1; ret  (not x + 1 == -x)
        let function = lift(&[0x89, 0xc8, 0xf7, 0xd0, 0x83, 0xc0, 0x01, 0xc3]);
        let output = run(&FixedMba, &function);
        assert!(output.edits.is_empty());
        let [change] = output.evidence.as_slice() else {
            panic!("{:#?}", output.payload)
        };
        assert_eq!(change.rule, "mba.not_plus_one");
        assert_eq!(change.kind, ChangeKind::ExpressionAnnotated);
        assert!(change.edits.is_empty());
    }
}
