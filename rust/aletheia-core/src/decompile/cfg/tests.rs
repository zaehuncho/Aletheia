use super::*;
use crate::decompile::native::tests::{ReplayEnd, assert_seeded_execution, seeded_machine};
use crate::decompile::{Renderer, eval};
use crate::ir::evaluate::EvalError;
use crate::{decompile::native, disasm, ir};

const BASE: u64 = 0x1_4000_0000;
const ENTRY: u64 = BASE + 0x1000;

fn lift(code: &[u8]) -> (ir::Function, Vec<disasm::Instruction>) {
    let decoded = disasm::disassemble_recursive(code, ENTRY, &[ENTRY], 64);
    let function =
        ir::lift_function(Some(BASE), ENTRY, &decoded, Vec::new(), Cancellation::NEVER).unwrap();
    (function, decoded)
}

fn render_ast(
    function: &ir::Function,
    decoded: &[disasm::Instruction],
) -> crate::decompile::DecompiledFunction {
    let (frame, stack) = ir::frame::recover(function, Ok(None), Cancellation::NEVER).unwrap();
    native::render_with_imports(
        "cfg_fixture",
        function,
        (&frame, &stack),
        decoded,
        None,
        (&native::ImportSlots::default(), Some(Renderer::Ast), None),
        Cancellation::NEVER,
    )
    .unwrap()
    .0
}

fn analyze_code(code: &[u8], end: impl Fn(u32) -> ReplayEnd) -> (LayoutBlocks, Analysis) {
    let (function, decoded) = lift(code);
    let view = render_ast(&function, &decoded);
    assert_seeded_execution(&function, &view, seeded_machine, end);
    let layout = Layout::new(&function, Cancellation::NEVER).unwrap();
    let mut budget = Budget::new(Cancellation::NEVER);
    let blocks = BlockGraph::from_layout(&layout, &mut budget).unwrap();
    let analysis = blocks.graph.analyze(&mut budget).unwrap();
    (blocks, analysis)
}

fn parents(tree: &Dominance, count: usize) -> Vec<Option<usize>> {
    (0..count).map(|at| tree.immediate(at)).collect()
}

fn can_reach(
    adjacency: &[Vec<usize>],
    start: usize,
    target: usize,
    blocked: Option<usize>,
) -> bool {
    let mut seen = vec![false; adjacency.len()];
    let mut pending = vec![start];
    while let Some(at) = pending.pop() {
        if blocked == Some(at) || std::mem::replace(&mut seen[at], true) {
            continue;
        }
        if at == target {
            return true;
        }
        pending.extend(&adjacency[at]);
    }
    false
}

#[test]
fn dominance_and_post_dominance_agree_with_path_queries_on_small_graphs() {
    const NODES: usize = 3;
    for edges in 0..1 << (NODES * NODES) {
        let mut adjacency: Vec<Vec<usize>> = (0..NODES)
            .map(|from| {
                (0..NODES)
                    .filter(|&to| edges & (1 << (from * NODES + to)) != 0)
                    .collect()
            })
            .collect();
        let mut budget = Budget::new(Cancellation::NEVER);
        let blocks = adjacency
            .iter()
            .cloned()
            .map(|successors| Block {
                successors,
                unresolved: Vec::new(),
            })
            .collect();
        let proof = BlockGraph::new(0, blocks, &mut budget)
            .unwrap()
            .analyze(&mut budget)
            .unwrap();
        let reaches = |from, to| can_reach(&adjacency, from, to, None);
        let reachable: Vec<_> = (0..NODES).map(|at| reaches(0, at)).collect();
        let terminal: Vec<_> = (0..NODES)
            .map(|at| {
                adjacency[at].is_empty()
                    || (0..NODES).all(|other| !reaches(at, other) || reaches(other, at))
                        && !(0..NODES)
                            .any(|other| reaches(at, other) && adjacency[other].is_empty())
            })
            .collect();
        for (at, &reachable) in reachable.iter().enumerate() {
            for candidate in 0..NODES {
                let expected = reachable && !can_reach(&adjacency, 0, at, Some(candidate));
                assert_eq!(
                    proof.dominators.dominates(candidate, at),
                    expected,
                    "{edges:#x} {candidate} {at}"
                );
            }
        }
        for (at, terminal) in terminal.into_iter().enumerate() {
            if terminal {
                adjacency[at].push(NODES);
            }
        }
        adjacency.push(Vec::new());
        for (at, &reachable) in reachable.iter().enumerate() {
            for candidate in 0..=NODES {
                let expected = reachable && !can_reach(&adjacency, at, NODES, Some(candidate));
                assert_eq!(
                    proof.post_dominators.dominates(candidate, at),
                    expected,
                    "{edges:#x} {candidate} {at}"
                );
            }
        }
    }
}

#[test]
fn diamond_partitions_instructions_and_finds_the_join() {
    let code = [
        0x85, 0xc9, 0x74, 0x07, // test ecx, ecx; je other
        0xb8, 1, 0, 0, 0, 0xeb, 0x05, // mov eax, 1; jmp done
        0xb8, 2, 0, 0, 0,    // other: mov eax, 2
        0xc3, // done: ret
    ];
    let (blocks, analysis) = analyze_code(&code, |_| ReplayEnd::Return);
    assert_eq!(blocks.instructions, [0..2, 2..4, 4..5, 5..6]);
    assert_eq!(
        blocks.graph.predecessors,
        [vec![], vec![0], vec![0], vec![1, 2]]
    );
    assert_eq!(
        parents(&analysis.dominators, 4),
        [None, Some(0), Some(0), Some(0)]
    );
    assert_eq!(
        parents(&analysis.post_dominators, 4),
        [Some(3), Some(3), Some(3), Some(4)]
    );
    assert!(analysis.dominators.dominates(0, 3));
    assert!(!analysis.dominators.dominates(1, 3));
    assert_eq!(analysis.loops, LoopForest::default());
}

#[test]
fn nested_loops_have_separate_headers_latches_and_parent() {
    let code = [
        0x85, 0xc9, 0x74, 0x0c, // outer: test ecx, ecx; je done
        0x85, 0xd2, 0x74, 0x04, // inner: test edx, edx; je next
        0xff, 0xca, 0xeb, 0xf8, // dec edx; jmp inner
        0xff, 0xc9, 0xeb, 0xf0, // next: dec ecx; jmp outer
        0xc3, // done: ret
    ];
    let (_, analysis) = analyze_code(&code, |_| ReplayEnd::Return);
    assert_eq!(
        parents(&analysis.dominators, 5),
        [None, Some(0), Some(1), Some(1), Some(0)]
    );
    assert_eq!(
        parents(&analysis.post_dominators, 5),
        [Some(4), Some(3), Some(1), Some(0), Some(5)]
    );
    assert_eq!(
        analysis.loops.natural,
        [
            NaturalLoop {
                header: 0,
                latches: vec![3],
                members: vec![0, 1, 2, 3],
                parent: None
            },
            NaturalLoop {
                header: 1,
                latches: vec![2],
                members: vec![1, 2],
                parent: Some(0)
            },
        ]
    );
    assert!(analysis.loops.irreducible.is_empty());
}

#[test]
fn multi_exit_loop_only_joins_at_the_virtual_exit() {
    let code = [
        0x85, 0xc9, 0x74, 0x08, // head: test ecx, ecx; je done_a
        0x85, 0xd2, 0x74, 0x05, // test edx, edx; je done_b
        0xff, 0xc9, 0xeb, 0xf4, // dec ecx; jmp head
        0xc3, 0xc3, // done_a: ret; done_b: ret
    ];
    let (_, analysis) = analyze_code(&code, |_| ReplayEnd::Return);
    assert_eq!(analysis.virtual_exit, 5);
    assert_eq!(
        parents(&analysis.post_dominators, 5),
        [Some(5), Some(5), Some(0), Some(5), Some(5)]
    );
    assert_eq!(
        analysis.loops.natural,
        [NaturalLoop {
            header: 0,
            latches: vec![2],
            members: vec![0, 1, 2],
            parent: None
        },]
    );
}

#[test]
fn unresolved_indirect_and_absent_direct_targets_are_preserved() {
    let (blocks, analysis) = analyze_code(&[0x85, 0xc9, 0x74, 0x02, 0xff, 0xe0, 0xc3], |seed| {
        if seed == 0 {
            ReplayEnd::Return
        } else {
            ReplayEnd::Unavailable {
                ir: EvalError::Unsupported(ENTRY + 4),
                at: ENTRY + 4,
            }
        }
    });
    assert_eq!(
        blocks.graph.blocks[1].unresolved,
        [UnresolvedExit::UnknownEffectOrTarget]
    );
    assert_eq!(
        analysis.post_dominators.immediate(0),
        Some(analysis.virtual_exit)
    );

    let (blocks, analysis) = analyze_code(&[0x75, 0x40, 0xc3], |seed| {
        if seed & 8 == 0 {
            ReplayEnd::Unavailable {
                ir: EvalError::MissingInstruction(ENTRY + 0x42),
                at: ENTRY,
            }
        } else {
            ReplayEnd::Return
        }
    });
    assert_eq!(blocks.graph.blocks[0].successors, [1]);
    assert_eq!(
        blocks.graph.blocks[0].unresolved,
        [UnresolvedExit::MissingTarget(ENTRY + 0x42)]
    );
    assert_eq!(
        analysis.post_dominators.immediate(0),
        Some(analysis.virtual_exit)
    );
}

#[test]
fn terminal_cycle_and_no_return_path_both_reach_the_virtual_exit() {
    let mut budget = Budget::new(Cancellation::NEVER);
    let blocks = [vec![1, 4], vec![2], vec![3], vec![2], vec![], vec![4]]
        .into_iter()
        .map(|successors| Block {
            successors,
            unresolved: Vec::new(),
        })
        .collect();
    let graph = BlockGraph::new(0, blocks, &mut budget).unwrap();
    let analysis = graph.analyze(&mut budget).unwrap();
    assert_eq!(analysis.virtual_exit, 6);
    assert_eq!(
        parents(&analysis.dominators, 6),
        [None, Some(0), Some(1), Some(2), Some(0), None]
    );
    assert_eq!(
        parents(&analysis.post_dominators, 6),
        [Some(6), Some(2), Some(6), Some(6), Some(6), None]
    );
    assert!(!analysis.post_dominators.contains(5));
    assert_eq!(analysis.loops.natural[0].members, [2, 3]);
}

#[test]
fn overlapping_layouts_and_budget_stops_do_not_supply_silent_facts() {
    let mut decoded = disasm::disassemble_linear(&[0x48, 0x89, 0xc8, 0xc3], ENTRY, 64);
    decoded.extend(disasm::disassemble_linear(&[0x89, 0xc8], ENTRY + 1, 64));
    decoded.sort_by_key(|instruction| instruction.address);
    let function =
        ir::lift_function(Some(BASE), ENTRY, &decoded, Vec::new(), Cancellation::NEVER).unwrap();
    for seed in 0..64 {
        assert!(matches!(
            seeded_machine(seed).run(&function, 64),
            Err(EvalError::InstructionSpan(va)) if va == ENTRY + 1
        ));
    }
    let view = render_ast(&function, &decoded);
    let report = eval::validate(
        view.ast.as_ref().unwrap(),
        &function,
        64,
        Cancellation::NEVER,
    )
    .unwrap();
    assert!(
        matches!(
            report.outcome,
            eval::Outcome::Inconclusive {
                evaluator: eval::Evaluator::Ir,
                input: 0,
                ..
            }
        ),
        "{report:?}"
    );
    let layout = Layout::new(&function, Cancellation::NEVER).unwrap();
    let blocks = BlockGraph::from_layout(&layout, &mut Budget::new(Cancellation::NEVER)).unwrap();
    assert!(blocks.overlapping);
    assert_eq!(blocks.instructions, [0..1, 1..2, 2..3]);
    let limited =
        BlockGraph::from_layout(&layout, &mut Budget::bounded(2, 500, Cancellation::NEVER));
    assert!(matches!(limited, Err(Error::BlockLimit { limit: 2 })));
    let limited = blocks
        .graph
        .analyze(&mut Budget::bounded(3, 3, Cancellation::NEVER));
    assert!(matches!(limited, Err(Error::WorkLimit)));
    let stop = || true;
    let canceled = blocks
        .graph
        .analyze(&mut Budget::new(Cancellation::new(&stop)));
    assert!(matches!(canceled, Err(Error::Cancelled(_))));
}

#[test]
fn two_entry_regions_match_legacy_reports_for_both_assembly_fixtures() {
    // The bodies from tests/fixtures/ir_irreducible.asm, with short branches.
    let simple = [
        0x31, 0xc0, 0x85, 0xc9, 0x74, 0x1f, 0xf7, 0xc2, 1, 0, 0, 0, 0x75, 0x09, 0x05, 0xff, 0xff,
        0xff, 0x7f, 0xff, 0xc9, 0x74, 0x0e, 0x35, 0xdf, 0x9b, 0x57, 0x13, 0x05, 0x05, 0, 0, 0x40,
        0xff, 0xc9, 0x75, 0xe9, 0xc3,
    ];
    let nested = [
        0x31, 0xc0, 0x85, 0xc9, 0x74, 0x31, 0x41, 0x89, 0xd0, 0x41, 0x83, 0xe0, 3, 0x41, 0xff,
        0xc0, 0xf7, 0xc1, 1, 0, 0, 0, 0x75, 0x0a, 0x05, 0xff, 0xff, 0xff, 0x7f, 0x41, 0xff, 0xc8,
        0x74, 0x0f, 0x35, 0xdf, 0x9b, 0x57, 0x13, 0x05, 0x05, 0, 0, 0x40, 0x41, 0xff, 0xc8, 0x75,
        0xe7, 0x01, 0xc8, 0xff, 0xc9, 0xeb, 0xcb, 0xc3,
    ];
    for (code, offsets) in [
        (simple.as_slice(), [0x0e, 0x17]),
        (nested.as_slice(), [0x18, 0x22]),
    ] {
        let (function, decoded) = lift(code);
        let (frame, _) = ir::frame::recover(&function, Ok(None), Cancellation::NEVER).unwrap();
        let legacy = native::render(
            "cycles",
            &function,
            &frame,
            &decoded,
            None,
            Cancellation::NEVER,
        )
        .unwrap()
        .irreducible_flow
        .unwrap();
        assert!(!legacy.scan_limited);
        let (blocks, analysis) = analyze_code(code, |_| ReplayEnd::Return);
        let [region] = analysis.loops.irreducible.as_slice() else {
            panic!("{:?}", analysis.loops.irreducible);
        };
        let [old] = legacy.regions.as_slice() else {
            panic!("{:?}", legacy.regions)
        };
        let entries: Vec<_> = region
            .entries
            .iter()
            .map(|&block| {
                function.instructions[blocks.instructions[block].start]
                    .source
                    .va
            })
            .collect();
        assert_eq!(entries, offsets.map(|offset| ENTRY + offset));
        assert_eq!(
            entries,
            old.entries
                .iter()
                .map(|entry| entry.address)
                .collect::<Vec<_>>()
        );
        assert_eq!(entries[0], old.start_address);
        assert_eq!(
            region
                .members
                .iter()
                .map(|&block| blocks.instructions[block].len())
                .sum::<usize>(),
            old.instruction_count,
        );
    }
}

#[test]
fn seeded_ten_thousand_block_graphs_fit_a_small_stack() {
    use crate::decompile::{
        ast::{self, NativeIntrinsic, Origin, Role, StmtKind},
        lower::Lowerer,
    };

    const BLOCKS: usize = 10_000;
    const BRANCH_BYTES: usize = 6;
    std::thread::Builder::new()
        .stack_size(256 * 1024)
        .spawn(|| {
            let cancel = Cancellation::NEVER;
            for (initial_seed, nested) in [(0x28eb_779d_u64, false), (0xc819_b653, true)] {
                let mut seed = initial_seed;
                let turn = BLOCKS / 2 + (initial_seed as usize & 127);
                let mut code = Vec::with_capacity((BLOCKS - 2) * BRANCH_BYTES + 2);
                for at in 0..BLOCKS - 2 {
                    seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                    // Every conditional has a forward fallthrough. The cyclic
                    // graph has many nested back edges and a shared exit.
                    let target = if nested {
                        if at < turn {
                            BLOCKS - 1
                        } else {
                            BLOCKS - 3 - at
                        }
                    } else {
                        at + 2 + ((seed >> 32) as usize % (BLOCKS - at - 2))
                    };
                    let offset = if target == BLOCKS - 1 {
                        (BLOCKS - 2) * BRANCH_BYTES + 1
                    } else {
                        target * BRANCH_BYTES
                    };
                    let next = code.len() + BRANCH_BYTES;
                    let displacement = offset as i32 - next as i32;
                    code.extend_from_slice(&[0x0f, if seed & 1 == 0 { 0x84 } else { 0x85 }]);
                    code.extend_from_slice(&displacement.to_le_bytes());
                }
                code.extend_from_slice(&[0xc3, 0xc3]);

                let decoded = disasm::disassemble_linear(&code, ENTRY, 64);
                let function =
                    ir::lift_function(Some(BASE), ENTRY, &decoded, Vec::new(), cancel).unwrap();
                let layout = Layout::new(&function, cancel).unwrap();
                let blocks = BlockGraph::from_layout(&layout, &mut Budget::new(cancel)).unwrap();
                assert_eq!(function.instructions.len(), BLOCKS);
                assert_eq!(blocks.instructions.len(), BLOCKS);
                assert!(!blocks.overlapping);

                let cfg_stopped = nested
                    && match blocks.graph.analyze(&mut Budget::new(cancel)) {
                        Ok(_) => false,
                        Err(Error::WorkLimit) => true,
                        Err(error) => panic!("seed {initial_seed:#x}: {error}"),
                    };
                let mut lower =
                    Lowerer::new(&layout, "stress", "void", None, None, false, Vec::new());
                for instruction in &function.instructions {
                    let va = instruction.source.va;
                    let origin = Some(Origin {
                        va,
                        role: Role::Controls,
                    });
                    match instruction.operation {
                        ir::Operation::Branch {
                            condition,
                            target_va,
                            fallthrough_va,
                        } => {
                            let cond = lower.intrinsic(
                                "win64_condition",
                                "flag test",
                                origin,
                                Some(NativeIntrinsic::Branch {
                                    condition,
                                    target_va,
                                    fallthrough_va,
                                    predicate: None,
                                }),
                            );
                            let then = lower.edge(target_va, origin);
                            lower.push(
                                StmtKind::If {
                                    cond,
                                    then,
                                    otherwise: None,
                                },
                                va,
                                Role::Controls,
                            );
                        }
                        ir::Operation::Return { stack_adjust } => {
                            lower.native_return(None, va, stack_adjust);
                        }
                        ref other => panic!("unexpected operation: {other:?}"),
                    }
                    lower.finish_row(va);
                }
                let ast = lower.finish(&[], cancel).unwrap();
                let violations = ast::check::validate(&ast, Some(&function));
                assert!(
                    violations.is_empty(),
                    "seed {initial_seed:#x}: {:?}",
                    violations.first()
                );
                assert_eq!(ast.metrics.unresolved_transfers, 0);
                if cfg_stopped {
                    assert!(ast.metrics.budget_stops > 0);
                    assert!(
                        ast.diagnostics
                            .iter()
                            .any(|diagnostic| diagnostic.code == "structure.loop_analysis")
                    );
                } else if !nested {
                    assert_eq!(ast.metrics.budget_stops, 0);
                }
            }
        })
        .unwrap()
        .join()
        .unwrap();
}
