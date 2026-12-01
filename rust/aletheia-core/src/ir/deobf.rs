//! Deobfuscation pass manager (T03, master-plan contracts C4 and C5).
//!
//! One [`PassManager`] runs a versioned [`PipelineSpec`] over any
//! [`PassTarget`] to a fixpoint and returns the normalized target with a
//! deterministic [`DeobfuscationReport`]. Every rewrite carries one
//! [`Validation`]; by default only proved rewrites are applied (decision B1).
//! The original target is never modified.
//!
//! This module implements the target for `ir::Function`, with the edits
//! [`FunctionEdit::ReplaceOp`], [`FunctionEdit::NopOut`],
//! [`FunctionEdit::Prune`], and [`FunctionEdit::AddShortcutRead`], and wraps
//! the existing `ir::simplify` passes. The differential validator lives in
//! `ir::evaluate::differential` and returns [`Validation`] from [`report`].
//!
//! Limits: at most [`MAX_ROUNDS`] rounds, [`MAX_PASS_RUNS`] pass runs,
//! [`MAX_VALIDATOR_INPUTS`] validator inputs, and [`MAX_BISECTION_CHECKS`]
//! validator calls to bisect one rejected pass run. A run that reaches a
//! limit returns its last accepted state with a `Partial` report.

mod manager;
mod passes;
pub mod report;

pub use manager::{
    EditError, MAX_PASS_EDIT_REFERENCES, MAX_PASS_EDITS, MAX_PASS_EVIDENCE, ManagerError,
    NoValidator, Outcome, Pass, PassContext, PassManager, PassOutput, PassTarget, Scope, Skipped,
    Validator,
};
pub use passes::{
    DISPATCHERS_ID, DispatcherShortcuts, FixedMba, FunctionEdit, MAX_FUNCTION_EDITS,
    MAX_SHORTCUT_READS, MBA_ID, OpaquePredicates, PREDICATES_ID, native_passes,
};
pub use report::*;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cancellation::{Cancellation, Cancelled};
    use crate::ir::evaluate::{EvalError, Machine};
    use crate::ir::{Function, Gpr, Operation, Target, simplify};
    use std::collections::BTreeSet;

    const ENTRY: u64 = 0x1400_01000;
    const STACK: u64 = 0x2000;
    const INPUTS: [u64; 8] = [
        0,
        1,
        2,
        0x7fff_ffff,
        0x8000_0000,
        0xffff_ffff,
        0x1234,
        0x9e37_79b9,
    ];

    /// An opaque branch to `int3` guards the `flattened_leaf` dispatcher of
    /// tests/fixtures/ir_dispatchers.asm. It returns (ecx + 7) ^ 0x12345678.
    const TWO_ROUND: [u8; 54] = [
        0x31, 0xc0, // +0  xor eax, eax
        0x39, 0xc9, // +2  cmp ecx, ecx
        0x75, 0x2f, // +4  jne trap
        0x41, 0xb8, 1, 0, 0, 0, // +6  mov r8d, 1
        0xeb, 0x00, // +12 jmp dispatch
        0x41, 0x83, 0xf8, 1, 0x74, 0x11, // +14 dispatch: cmp r8d, 1; je first
        0x41, 0x83, 0xf8, 2, 0x75, 0x15, // +20 cmp r8d, 2; jne done
        0x83, 0xc0, 7, // +26 second: add eax, 7
        0x41, 0xb8, 3, 0, 0, 0, // +29 mov r8d, 3
        0xeb, 0xe9, // +35 jmp dispatch
        0x01, 0xc8, // +37 first: add eax, ecx
        0x41, 0xb8, 2, 0, 0, 0, // +39 mov r8d, 2
        0xeb, 0xdf, // +45 jmp dispatch
        0x35, 0x78, 0x56, 0x34, 0x12, // +47 done: xor eax, 0x12345678
        0xc3, // +52 ret
        0xcc, // +53 trap: int3
    ];

    /// An input-dependent branch and an opaque one. Returns 2 when ecx is 0
    /// and 1 otherwise.
    const MUTANT: [u8; 21] = [
        0x85, 0xc9, // +0  test ecx, ecx
        0x74, 0x0a, // +2  je zero
        0xb8, 1, 0, 0, 0, // +4  mov eax, 1
        0x39, 0xd2, // +9  cmp edx, edx
        0x75, 0x07, // +11 jne trap
        0xc3, // +13 ret
        0xb8, 2, 0, 0, 0,    // +14 zero: mov eax, 2
        0xc3, // +19 ret
        0xcc, // +20 trap: int3
    ];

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

    fn execute(function: &Function, rcx: u64) -> Result<(u64, Vec<(u64, bool)>), EvalError> {
        let mut machine = Machine::default();
        machine.set_register(Gpr::Rcx, rcx);
        machine.set_register(Gpr::Rsp, STACK);
        machine.map_memory(STACK, u64::MAX.to_le_bytes().to_vec(), false)?;
        let execution = machine.run(function, 4096)?;
        let branches = execution
            .branches
            .iter()
            .map(|branch| (branch.source_va, branch.taken))
            .collect();
        Ok((execution.machine.register(Gpr::Rax), branches))
    }

    /// Compares RAX and termination on eight fixed RCX values through the
    /// public `Machine::run`.
    struct MachineValidator;

    impl Validator<Function> for MachineValidator {
        fn check(
            &self,
            before: &Function,
            after: &Function,
            _: Scope,
            _: Cancellation<'_>,
        ) -> Validation {
            let mut directions = BTreeSet::new();
            for (index, &rcx) in INPUTS.iter().enumerate() {
                let input = Input {
                    index: index as u32,
                    origin: InputOrigin::Supplied,
                    registers: vec![RegisterInput {
                        register: Gpr::Rcx,
                        value: rcx,
                    }],
                    xmm: Vec::new(),
                    memory: Vec::new(),
                };
                let (expected, branches) = match execute(before, rcx) {
                    Ok(result) => result,
                    Err(error) => {
                        return Validation::Inconclusive {
                            reason: InconclusiveReason::Evaluator {
                                message: error.to_string(),
                            },
                        };
                    }
                };
                directions.extend(branches);
                let divergence = match execute(after, rcx) {
                    Ok((actual, _)) if actual == expected => continue,
                    Ok((actual, _)) => Divergence {
                        observable: Observable::Register { register: Gpr::Rax },
                        expected: ObservedValue::Bits { bits: expected },
                        actual: ObservedValue::Bits { bits: actual },
                        first_va: None,
                    },
                    Err(error) => Divergence {
                        observable: Observable::Termination,
                        expected: ObservedValue::Bits { bits: expected },
                        actual: ObservedValue::Stopped {
                            va: None,
                            message: error.to_string(),
                        },
                        first_va: None,
                    },
                };
                return Validation::Rejected {
                    counterexample: input,
                    divergence,
                };
            }
            let branches = before
                .instructions
                .iter()
                .filter(|instruction| matches!(instruction.operation, Operation::Branch { .. }))
                .count() as u32;
            Validation::Tested {
                inputs: INPUTS.len() as u32,
                seed: 0,
                coverage: Coverage {
                    branch_directions: directions.len() as u32,
                    total_branch_directions: 2 * branches,
                    instructions: None,
                    total_instructions: before.instructions.len() as u32,
                },
            }
        }
    }

    /// A seeded wrong pass: it removes every conditional branch at its listed
    /// offsets by keeping the fallthrough, and makes `claim` for each.
    struct KeepFallthrough {
        offsets: Vec<u64>,
        claim: Validation,
    }

    impl KeepFallthrough {
        fn proved(offsets: Vec<u64>) -> Self {
            Self {
                offsets,
                claim: Validation::Proved {
                    method: ProofMethod::Constructive,
                },
            }
        }
    }

    impl Pass<Function> for KeepFallthrough {
        fn id(&self) -> &'static str {
            "test.keep_fallthrough"
        }

        fn version(&self) -> u32 {
            1
        }

        fn preconditions(&self, _: &Function) -> Result<(), SkipReason> {
            Ok(())
        }

        fn run(
            &self,
            target: &Function,
            _: &mut PassContext<'_>,
            _: Cancellation<'_>,
        ) -> Result<PassOutput<Function>, Cancelled> {
            let mut output = PassOutput::unchanged(PassPayload::None);
            for offset in &self.offsets {
                let Some(instruction) = target
                    .instructions
                    .iter()
                    .find(|instruction| instruction.source.va == ENTRY + offset)
                else {
                    continue;
                };
                let Operation::Branch { fallthrough_va, .. } = instruction.operation else {
                    continue;
                };
                output.evidence.push(ChangeEvidence {
                    kind: ChangeKind::BranchResolved,
                    sources: vec![instruction.source],
                    rule: format!("test.offset_{offset}"),
                    validation: self.claim.clone(),
                    depends_on: Vec::new(),
                    edits: vec![output.edits.len() as u32],
                });
                output.edits.push(FunctionEdit::ReplaceOp {
                    va: instruction.source.va,
                    operation: Operation::Jump {
                        target: Target::Direct { va: fallthrough_va },
                    },
                });
            }
            if !output.edits.is_empty() {
                output.edits.push(FunctionEdit::Prune);
            }
            Ok(output)
        }
    }

    fn vas(sources: &[crate::ir::Source]) -> Vec<u64> {
        sources.iter().map(|source| source.va - ENTRY).collect()
    }

    fn outcome_of(record: &PassRecord) -> (&str, u32, &PassOutcome) {
        (&record.pass_id, record.round, &record.outcome)
    }

    #[test]
    fn a_pruned_opaque_alternate_lets_the_dispatcher_pass_run_in_round_two() {
        let original = lift(&TWO_ROUND);
        // Today's fixed order (dispatchers, then predicates, once) leaves the
        // dispatcher: the reachable `int3` blocks the dispatcher pass.
        let legacy = simplify::dispatchers(&original, Cancellation::NEVER).unwrap();
        assert!(legacy.simplified.is_none() && legacy.report.skipped.is_some());
        let legacy = simplify::opaque_predicates(&original, Cancellation::NEVER)
            .unwrap()
            .simplified
            .unwrap();
        assert!(
            legacy
                .instructions
                .iter()
                .any(|instruction| instruction.source.va == ENTRY + 14)
        );

        let manager = PassManager::native(Box::new(MachineValidator));
        let outcome = manager
            .run(
                &original,
                &PipelineSpec::native_default(),
                Cancellation::NEVER,
            )
            .unwrap();
        let report = &outcome.report;
        assert_eq!(outcome.original, original);
        assert_eq!(report.rounds, 3);
        assert_eq!(report.status, ReportStatus::Complete);
        let outcomes: Vec<_> = report.records.iter().map(outcome_of).collect();
        assert_eq!(outcomes.len(), 9, "{outcomes:#?}");
        assert_eq!(
            outcomes[0],
            (
                DISPATCHERS_ID,
                1,
                &PassOutcome::Skipped {
                    reason: SkipReason::UnknownEffects {
                        count: 1,
                        first_va: ENTRY + 53,
                        mnemonics: vec!["int3".into()],
                    },
                    message: "The reachable function has calls, unsupported effects, or unresolved control flow."
                        .into(),
                }
            )
        );
        assert_eq!(outcomes[1], (PREDICATES_ID, 1, &PassOutcome::Applied));
        assert_eq!(outcomes[2], (MBA_ID, 1, &PassOutcome::NoChange));
        assert_eq!(outcomes[3], (DISPATCHERS_ID, 2, &PassOutcome::Applied));
        assert!(
            outcomes[4..]
                .iter()
                .all(|(_, _, outcome)| **outcome == PassOutcome::NoChange)
        );

        let predicates = &report.records[1];
        assert_eq!(predicates.changes.len(), 2);
        assert_eq!(predicates.changes[0].kind, ChangeKind::BranchResolved);
        assert_eq!(
            predicates.changes[0].rule,
            "predicates.identical_register_operands"
        );
        assert_eq!(vas(&predicates.changes[0].sources), [4, 2]);
        assert_eq!(predicates.changes[1].kind, ChangeKind::UnreachableRemoved);
        assert_eq!(vas(&predicates.changes[1].sources), [53]);
        assert!(
            predicates
                .changes
                .iter()
                .all(|change| change.validation.label() == ClaimLabel::Proved)
        );
        assert!(matches!(
            predicates.spot_check,
            Some(Validation::Tested { inputs: 8, .. })
        ));
        assert!(matches!(predicates.payload, PassPayload::Predicates { .. }));

        let dispatchers = &report.records[3];
        let shortcuts: Vec<_> = dispatchers
            .changes
            .iter()
            .filter(|change| change.kind == ChangeKind::DispatcherShortcut)
            .map(|change| change.sources[0].va - ENTRY)
            .collect();
        assert_eq!(shortcuts, [12, 35, 45]);
        let removed = dispatchers.changes.last().unwrap();
        assert_eq!(removed.kind, ChangeKind::UnreachableRemoved);
        assert_eq!(vas(&removed.sources), [14, 18, 20, 24]);

        let normalized = &outcome.normalized;
        assert!(normalized.instructions.iter().all(|instruction| !matches!(
            instruction.operation,
            Operation::Branch { .. } | Operation::Unknown { .. }
        )));
        for rcx in INPUTS {
            let expected = (rcx as u32).wrapping_add(7) ^ 0x1234_5678;
            assert_eq!(execute(&original, rcx).unwrap().0, u64::from(expected));
            assert_eq!(execute(normalized, rcx).unwrap().0, u64::from(expected));
        }
        assert_eq!(report.budgets_used.validator_calls, 2);
        assert_eq!(report.budgets_used.validator_inputs, 16);
        // A pass that skips at run time still used a run.
        assert_eq!(report.budgets_used.pass_runs, 9);
    }

    #[test]
    fn a_seeded_wrong_pass_is_rejected_and_bisection_keeps_the_correct_edit() {
        let original = lift(&MUTANT);
        let mut manager = PassManager::new(Box::new(MachineValidator));
        manager
            .register(Box::new(KeepFallthrough::proved(vec![2, 11])))
            .unwrap();
        let outcome = manager
            .run(
                &original,
                &PipelineSpec::new(&["test.keep_fallthrough"]),
                Cancellation::NEVER,
            )
            .unwrap();
        let record = &outcome.report.records[0];
        assert_eq!(record.outcome, PassOutcome::Applied);

        // Dropping `je zero` changes the result for ecx == 0.
        let [rejected] = record.rejected.as_slice() else {
            panic!("{record:#?}")
        };
        assert_eq!(rejected.rule, "test.offset_2");
        let Validation::Rejected {
            counterexample,
            divergence,
        } = &rejected.validation
        else {
            panic!("{:#?}", rejected.validation)
        };
        assert_eq!(counterexample.index, 0);
        assert_eq!(
            counterexample.registers,
            [RegisterInput {
                register: Gpr::Rcx,
                value: 0
            }]
        );
        assert_eq!(
            *divergence,
            Divergence {
                observable: Observable::Register { register: Gpr::Rax },
                expected: ObservedValue::Bits { bits: 2 },
                actual: ObservedValue::Bits { bits: 1 },
                first_va: None,
            }
        );
        assert_eq!(rejected.validation.summary(), "rejected (input 0: rax)");

        // The correct fold of `jne trap` stays, and the trap is pruned.
        assert_eq!(record.changes.len(), 2);
        assert_eq!(record.changes[0].rule, "test.offset_11");
        assert!(record.changes[0].validation.is_proved());
        assert_eq!(vas(&record.changes[1].sources), [20]);
        assert!(matches!(
            record.spot_check,
            Some(Validation::Tested { inputs: 8, .. })
        ));
        let normalized = &outcome.normalized;
        assert!(matches!(
            normalized.instructions[1].operation,
            Operation::Branch { .. }
        ));
        assert!(matches!(
            normalized.instructions[4].operation,
            Operation::Jump { .. }
        ));
        assert_eq!(
            normalized.instructions.len(),
            original.instructions.len() - 1
        );
        for rcx in INPUTS {
            assert_eq!(
                execute(normalized, rcx).unwrap().0,
                if rcx == 0 { 2 } else { 1 }
            );
        }
        // Full set, then halves {offset 2} and {offset 11}.
        assert_eq!(outcome.report.budgets_used.bisection_checks, 2);
        // Round 2 retries the still-wrong edit and is rejected again.
        let second = &outcome.report.records[1];
        assert!(matches!(second.outcome, PassOutcome::Rejected { .. }));
        assert_eq!(outcome.report.rounds, 2);
        assert_eq!(outcome.report.status, ReportStatus::Complete);
    }

    #[test]
    fn aggressive_applies_a_pass_observed_claim_and_labels_its_removal_with_it() {
        let original = lift(&MUTANT);
        let observed = Validation::Observed {
            runs: 3,
            coverage: Coverage::default(),
        };
        let mut manager = PassManager::new(Box::new(NoValidator));
        manager
            .register(Box::new(KeepFallthrough {
                offsets: vec![11],
                claim: observed.clone(),
            }))
            .unwrap();
        let mut spec = PipelineSpec::new(&["test.keep_fallthrough"]);
        spec.policy = ApplyPolicy::Aggressive;
        let outcome = manager.run(&original, &spec, Cancellation::NEVER).unwrap();
        let record = &outcome.report.records[0];
        assert_eq!(record.outcome, PassOutcome::Applied);
        let [fold, removal] = record.changes.as_slice() else {
            panic!("{record:#?}")
        };
        assert_eq!(fold.rule, "test.offset_11");
        assert_eq!(fold.validation, observed);
        // The trap is removed because of the observed fold, so the removal
        // carries the same claim rather than the inconclusive spot check.
        assert_eq!(removal.kind, ChangeKind::UnreachableRemoved);
        assert_eq!(vas(&removal.sources), [20]);
        assert_eq!(removal.validation, observed);
        assert_eq!(
            record.spot_check,
            Some(Validation::Inconclusive {
                reason: InconclusiveReason::NoValidator
            })
        );
        assert_eq!(
            outcome.normalized.instructions.len(),
            original.instructions.len() - 1
        );
    }

    #[test]
    fn two_runs_serialize_to_identical_bytes() {
        let function = lift(&TWO_ROUND);
        let manager = PassManager::native(Box::new(MachineValidator));
        let spec = PipelineSpec::native_default();
        let first = manager.run(&function, &spec, Cancellation::NEVER).unwrap();
        let second = manager.run(&function, &spec, Cancellation::NEVER).unwrap();
        let bytes = serde_json::to_vec(&first.report).unwrap();
        assert_eq!(bytes, serde_json::to_vec(&second.report).unwrap());
        assert_eq!(first.normalized, second.normalized);
        let decoded: DeobfuscationReport = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(decoded, first.report);
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.starts_with(r#"{"schema_version":1,"pipeline":{"schema_version":1,"#));
        assert!(
            text.contains(r#""validation":{"kind":"proved","method":{"kind":"constructive"}}"#)
        );
    }

    #[test]
    fn a_second_run_over_the_normalized_function_changes_nothing() {
        let manager = PassManager::native(Box::new(MachineValidator));
        let spec = PipelineSpec::native_default();
        for bytes in [&TWO_ROUND[..], &MUTANT[..]] {
            let first = manager
                .run(&lift(bytes), &spec, Cancellation::NEVER)
                .unwrap();
            let second = manager
                .run(&first.normalized, &spec, Cancellation::NEVER)
                .unwrap();
            assert_eq!(second.normalized, first.normalized);
            assert_eq!(second.report.rounds, 1);
            assert!(
                second
                    .report
                    .records
                    .iter()
                    .all(|record| record.outcome != PassOutcome::Applied),
                "{:#?}",
                second.report.records
            );
        }
    }

    #[test]
    fn proved_changes_apply_without_a_validator() {
        let original = lift(&TWO_ROUND);
        let outcome = PassManager::native(Box::new(NoValidator))
            .run(
                &original,
                &PipelineSpec::native_default(),
                Cancellation::NEVER,
            )
            .unwrap();
        let checked = PassManager::native(Box::new(MachineValidator))
            .run(
                &original,
                &PipelineSpec::native_default(),
                Cancellation::NEVER,
            )
            .unwrap();
        assert_eq!(outcome.normalized, checked.normalized);
        assert_eq!(
            outcome.report.records[1].spot_check,
            Some(Validation::Inconclusive {
                reason: InconclusiveReason::NoValidator
            })
        );
    }
}
