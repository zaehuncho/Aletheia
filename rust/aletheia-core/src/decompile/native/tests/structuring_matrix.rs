//! T04-M2 byte fixtures corresponding to the 23 Python structuring shapes.

use super::semantic_validation::{ReplayEnd, assert_seeded_execution, seeded_machine};
use super::{
    COMPARISON_SWITCH, Cancellation, DecompiledFunction, ENTRY, Function,
    GUARDED_TABLE_DEFAULT_TAKEN, Gpr, Layout, ast, fixture_jump_table, guarded_table, lift_bytes,
    render_c_code, render_pair, render_pair_with_tables,
};
use crate::decompile::cfg::{BlockGraph, Budget, Error, LayoutBlocks};
use crate::decompile::eval;
use crate::decompile::render::Dialect;
use crate::ir::evaluate::{EvalError, Machine};
use crate::switches::JumpTable;

const DIAMOND: &[u8] = &[
    0x83, 0xf9, 1, 0x75, 7, // cmp ecx, 1 ; jne arm at 12
    0xb8, 2, 0, 0, 0, 0xeb, 5, // then at 5, jumps to 17
    0xb8, 3, 0, 0, 0, 0xc3, // else at 12, join at 17
];
const IF_THEN: &[u8] = &[
    0x31, 0xc0, 0x85, 0xc9, 0x74, 7, 0xb8, 1, 0, 0, 0, 0xeb, 0, 0xc3,
];
const PRETEST: &[u8] = &[
    0x31, 0xc0, 0xeb, 0, // entry jumps to loop header at 4
    0x85, 0xc9, 0x74, 4, // test ecx ; je exit at 12
    0xff, 0xc9, 0xeb, 0xf8, 0xc3, // body at 8, back to 4
];
const POSTTEST: &[u8] = &[
    0x31, 0xc0, // initialize eax
    0xff, 0xc0, 0xeb, 0, // body at 2 jumps to latch at 6
    0xff, 0xc9, 0x75, 0xf8, 0xc3, // decrement and test at 6, back to 2
];
const NESTED: &[u8] = &[
    0x85, 0xc9, 0x74, 12, // outer at 0, exit at 16
    0x85, 0xd2, 0x74, 4, // inner at 4, exit to outer latch at 12
    0xff, 0xca, 0xeb, 0xf8, // inner body and back edge to 4 at 8
    0xff, 0xc9, 0xeb, 0xf0, 0xc3, // outer latch at 12, back to 0
];
const BREAK_LOOP: &[u8] = &[
    0x85, 0xc9, 0x74, 10, // loop header, exit at 14
    0x39, 0xd1, 0x75, 2, // cmp ecx, edx ; jne latch at 10
    0xeb, 4, // break at 8, jump to 14
    0xff, 0xc9, 0xeb, 0xf2, 0xc3, // latch at 10, back to 0
];
const OUTER_BREAK: [u8; 24] = [
    0x85, 0xc9, 0x74, 19, // outer test, exit at 23
    0x85, 0xd2, 0x74, 11, // inner test, normal exit to outer latch at 19
    0x83, 0xfa, 1, 0x75, 2, // cmp edx, 1 ; jne inner latch at 15
    0xeb, 8, // multi-level break at 13, jump to 23
    0xff, 0xca, 0xeb, 0xf1, // inner latch, back to 4
    0xff, 0xc9, 0xeb, 0xe9, 0xc3, // outer latch, back to 0
];
const INDIRECT: &[u8] = &[
    0xff, 0xe0, // jmp rax
    0xb8, 1, 0, 0, 0, 0xeb, 14, // case 0 at 2
    0xb8, 2, 0, 0, 0, 0xeb, 7, // case 1 at 9
    0xb8, 3, 0, 0, 0, 0xeb, 0,    // case 2 at 16
    0xc3, // join at 23
];
const IRREDUCIBLE: &[u8] = &[
    0x85, 0xc9, 0x74, 4, // dispatch to entry at 4 or entry at 8
    0x85, 0xd2, 0x74, 4, // B at 4, successors C and exit
    0x85, 0xc0, 0x75, 0xf8, 0xc3, // C at 8, successors B and exit
];

fn graph(code: &[u8]) -> (Function, LayoutBlocks) {
    let (ir, _) = lift_bytes(code, &[ENTRY], Vec::new());
    let layout = Layout::new(&ir, Cancellation::NEVER).unwrap();
    let cfg = BlockGraph::from_layout(&layout, &mut Budget::new(Cancellation::NEVER)).unwrap();
    (ir, cfg)
}

fn start(ir: &Function, cfg: &LayoutBlocks, block: usize) -> u64 {
    ir.instructions[cfg.instructions[block].start].source.va - ENTRY
}

fn view(code: &[u8]) -> DecompiledFunction {
    let (legacy, evidence, _) = render_pair(code);
    check_flow(legacy, evidence)
}

fn table_view(code: &[u8], table: &JumpTable) -> (Function, DecompiledFunction) {
    let roots: Vec<_> = std::iter::once(ENTRY)
        .chain(table.cases.iter().map(|case| case.target_va))
        .collect();
    let (legacy, evidence, _) = render_pair_with_tables(code, &roots, vec![table.clone()]);
    let (ir, _) = lift_bytes(code, &roots, vec![table.clone()]);
    (ir, check_flow(legacy, evidence))
}

fn assert_aliased_selector_is_unverified(
    ir: &Function,
    view: &DecompiledFunction,
    table: &JumpTable,
) {
    let target = |seed: u32| table.cases[seed as usize % table.cases.len()].target_va;
    assert_seeded_execution(
        ir,
        view,
        |seed| {
            let mut machine = seeded_machine(seed);
            machine.set_register(Gpr::Rax, target(seed));
            machine
        },
        |seed| {
            ReplayEnd::Fault(EvalError::UnverifiedSwitchTarget {
                source_va: table.dispatch_va,
                target_va: target(seed),
            })
        },
    );
}

fn check_flow(legacy: DecompiledFunction, evidence: DecompiledFunction) -> DecompiledFunction {
    // The lifting helpers also validate instruction coverage, reachable
    // structure, legacy effect lines, and the lexed Evidence goto count.
    let a = evidence.control_flow.unwrap();
    let b = legacy.control_flow.unwrap();
    let metrics = &evidence.ast.as_ref().unwrap().metrics;
    assert!(a.gotos <= b.gotos, "{}", evidence.source);
    assert_eq!(
        a.unresolved_transfers, b.unresolved_transfers,
        "{}",
        evidence.source
    );
    assert_eq!(a.gotos, metrics.gotos as usize);
    assert_eq!(
        a.unresolved_transfers,
        metrics.unresolved_transfers as usize
    );
    evidence
}

fn line_at(view: &DecompiledFunction, offset: u64) -> &str {
    let location = view
        .source_locations
        .iter()
        .find(|row| row.address == ENTRY + offset)
        .unwrap_or_else(|| panic!("no source location at {offset:#x}\n{}", view.source));
    view.source.lines().nth(location.line - 1).unwrap().trim()
}

#[track_caller]
fn assert_transfer_at(
    result: &DecompiledFunction,
    offset: u64,
    matches: impl Fn(&ast::StmtKind) -> bool,
) {
    use ast::check::{Reference, statement_refs};

    let ast = result.ast.as_ref().unwrap();
    let mut pending = vec![ast.body];
    while let Some(id) = pending.pop() {
        let statement = &ast.stmts[id.0 as usize];
        if matches(&statement.kind)
            && statement
                .origins
                .iter()
                .any(|origin| origin.va == ENTRY + offset)
        {
            return;
        }
        statement_refs(&statement.kind, |reference| {
            if let Reference::Statement(child) = reference {
                pending.push(child);
            }
            Ok(())
        })
        .unwrap();
    }
    panic!("no matching transfer at {offset:#x}\n{}", result.source);
}

#[track_caller]
fn assert_break_at(result: &DecompiledFunction, offset: u64) {
    assert_transfer_at(result, offset, |kind| {
        matches!(kind, ast::StmtKind::Break { .. })
    });
}

#[track_caller]
fn assert_continue_at(result: &DecompiledFunction, offset: u64) {
    assert_transfer_at(result, offset, |kind| {
        matches!(kind, ast::StmtKind::Continue { .. })
    });
}

#[track_caller]
fn assert_exit_at(result: &DecompiledFunction, offset: u64) {
    assert_transfer_at(result, offset, |kind| {
        matches!(
            kind,
            ast::StmtKind::Break { .. } | ast::StmtKind::Goto { .. }
        )
    });
}

fn structured(view: &DecompiledFunction) {
    assert_eq!(view.control_flow.unwrap().gotos, 0, "{}", view.source);
}

const SHARED_RETURN_TAIL: &[u8] = &[
    0x48, 0x83, 0xec, 0x18, // sub rsp, 0x18
    0x85, 0xc9, 0x74, 6, // test ecx; je first at 14
    0x85, 0xd2, 0x74, 9, // test edx; je second at 21
    0xeb, 14, // jmp default at 28
    0xb8, 10, 0, 0, 0, 0xeb, 12, // first: mov eax, 10; jmp tail at 33
    0xb8, 12, 0, 0, 0, 0xeb, 5, // second: mov eax, 12; jmp tail at 33
    0xb8, 15, 0, 0, 0, // default falls through
    0x48, 0x83, 0xc4, 0x18, 0xc3, // add rsp, 0x18; ret
];

const LONG_SHARED_EXIT: &[u8] = &[
    0x53, 0x56, 0x57, 0x41, 0x54, 0x48, 0x83, 0xec, 0x18, // save four registers
    0x85, 0xc9, 0x74, 6, // zero first argument selects the first arm
    0x85, 0xd2, 0x78, 7, // negative second argument selects the second arm
    0xeb, 10, // otherwise
    0x8d, 0x42, 11, 0xeb, 9, // first arm, then jump to the epilogue
    0x8d, 0x41, 19, 0xeb, 4, // second arm, then jump to the epilogue
    0x8d, 0x44, 0x11, 7, // default falls through to the epilogue
    0x48, 0x83, 0xc4, 0x18, 0x41, 0x5c, 0x5f, 0x5e, 0x5b, 0xc3,
];

const SHARED_FAILURE: &[u8] = &[
    0x31, 0xc0, 0x85, 0xc9, 0x74, 19, // first failure branch to 25
    0x01, 0xc8, 0x31, 0xd0, 0x85, 0xd2, 0x74, 11, // live result and second failure branch
    0x83, 0xfa, 1, 0x77, 11, // normal path, second return at 30
    0xb8, 4, 0, 0, 0, 0xc3, // first normal return
    0x83, 0xc0, 7, 0xeb, 6, // shared failure work at 25, jump over the normal return
    0xb8, 20, 0, 0, 0, 0xc3, // second normal return
    0x83, 0xc0, 3, 0xc3, // finish failure path at 36
];

#[test]
fn common_exit_preserves_conditional_edges_into_a_shared_failure_path() {
    let (ir, _) = lift_bytes(SHARED_FAILURE, &[ENTRY], Vec::new());
    let cases = [(0, 0, 10), (0, 7, 10), (6, 0, 16), (4, 1, 4), (1, 3, 20)];
    let setup = |seed: u32| {
        let (a, b, _) = cases[seed as usize % cases.len()];
        let mut machine = seeded_machine(seed);
        machine.set_register(Gpr::Rcx, a);
        machine.set_register(Gpr::Rdx, b);
        machine
    };
    let c = render_c_code(SHARED_FAILURE);
    assert_eq!(c.dialect, Some(Dialect::C), "{}", c.source);
    for result in [view(SHARED_FAILURE), c] {
        for branch in [4, 12] {
            assert!(
                result.ast.as_ref().unwrap().stmts.iter().any(|statement| {
                    matches!(statement.kind, ast::StmtKind::Break { label: None })
                        && statement
                            .origins
                            .iter()
                            .any(|origin| origin.va == ENTRY + branch)
                }),
                "{}",
                result.source
            );
        }
        assert_seeded_execution(&ir, &result, setup, |_| ReplayEnd::Return);
        for (seed, (_, _, expected)) in cases.into_iter().enumerate() {
            let ast = result.ast.as_ref().unwrap();
            let run = eval::run(ast, setup(seed as u32), 128, Cancellation::NEVER).unwrap();
            assert_eq!(run.return_value, Some(expected));
        }
    }
}

#[test]
fn common_exit_shares_a_long_epilogue_and_keeps_jump_origins() {
    let result = view(LONG_SHARED_EXIT);
    assert_eq!(result.control_flow.unwrap().gotos, 1, "{}", result.source);
    assert!(result.source.contains("do {"), "{}", result.source);
    let ast = result.ast.as_ref().unwrap();
    assert_eq!(ast.metrics.duplicated_stmts, 0);
    for jump in [0x0b, 0x0f] {
        assert_transfer_at(
            &result,
            jump,
            |kind| matches!(kind, ast::StmtKind::Block(statements) if !statements.is_empty()),
        );
    }
    for jump in [0x16, 0x1b] {
        assert!(ast.stmts.iter().any(|statement| {
            matches!(statement.kind, ast::StmtKind::Break { label: None })
                && statement
                    .origins
                    .iter()
                    .any(|origin| origin.va == ENTRY + jump)
        }));
    }
    let (ir, _) = lift_bytes(LONG_SHARED_EXIT, &[ENTRY], Vec::new());
    let cases = [
        ((0, 7), 18),
        ((2, 5), 14),
        ((3, 0x8000_0000), 22),
        ((0, 0xffff_ffff), 10),
        ((0xffff_ffff, 0), 6),
    ];
    let setup = |seed: u32| {
        let ((a, b), _) = cases[seed as usize % cases.len()];
        let mut machine = seeded_machine(seed);
        machine.set_register(Gpr::Rcx, a);
        machine.set_register(Gpr::Rdx, b);
        machine.set_register(Gpr::Rsi, 0x7351_910b_7d3a_262f);
        machine.set_register(Gpr::R12, 0xda7e_18c0_a35b_5782);
        machine
    };
    assert_seeded_execution(&ir, &result, setup, |_| ReplayEnd::Return);
    for (index, (_, expected)) in cases.into_iter().enumerate() {
        let actual = eval::run(ast, setup(index as u32), 256, Cancellation::NEVER).unwrap();
        assert_eq!(actual.return_value, Some(expected));
    }
}

#[test]
fn common_exit_keeps_a_suffix_entry_into_the_prefix_explicit() {
    let mut code = LONG_SHARED_EXIT[..9].to_vec();
    code.extend([0x45, 0x85, 0xc0, 0x75, 0x22]); // enter suffix at 0x30
    code.extend_from_slice(&LONG_SHARED_EXIT[9..]);
    code.extend([0xeb, 0xeb]); // suffix jumps back to the second arm
    let result = view(&code);
    assert_break_at(&result, 0x1b);
    assert_break_at(&result, 0x20);
    assert!(line_at(&result, 0x30).starts_with(&format!("goto L_{:x};", ENTRY + 0x1d)));
    assert!(result.source.contains(&format!("L_{:x}:", ENTRY + 0x1d)));
    let (ir, _) = lift_bytes(&code, &[ENTRY], Vec::new());
    assert_seeded_execution(
        &ir,
        &result,
        |seed| {
            let mut state = seeded_machine(seed);
            state.set_register(Gpr::Rcx, u64::from(seed & 1));
            state.set_register(Gpr::Rdx, if seed & 2 == 0 { 7 } else { u64::MAX });
            state.set_register(Gpr::R8, u64::from(seed & 4));
            state.set_register(Gpr::Rsi, 0x7351_910b_7d3a_262f);
            state.set_register(Gpr::R12, 0xda7e_18c0_a35b_5782);
            state
        },
        |_| ReplayEnd::Return,
    );
}

#[test]
fn common_exit_keeps_direct_and_conditional_jumps_with_shortcut_reads() {
    use super::{ImportSlots, Renderer, render_with_imports};
    use crate::ir::{ShortcutReads, SnapshotRead, Width};

    for (code, jump, tail) in [(LONG_SHARED_EXIT, 0x16, 33), (SHARED_FAILURE, 4, 25)] {
        let (mut ir, decoded) = lift_bytes(code, &[ENTRY], Vec::new());
        ir.shortcut_reads.push(ShortcutReads {
            jump_va: ENTRY + jump,
            reads: vec![SnapshotRead {
                va: 0x9000,
                width: Width::W8,
                bits: 0,
            }],
        });
        let (frame, stack) = crate::ir::frame::recover(&ir, Ok(None), Cancellation::NEVER).unwrap();
        let (result, _) = render_with_imports(
            "func_1000",
            &ir,
            (&frame, &stack),
            &decoded,
            None,
            (&ImportSlots::default(), Some(Renderer::Ast), None),
            Cancellation::NEVER,
        )
        .unwrap();
        let destination = format!("goto L_{:x};", ENTRY + tail);
        let lines: Vec<_> = result.source.lines().collect();
        assert!(
            result.source_locations.iter().any(|location| {
                location.address == ENTRY + jump && lines[location.line - 1].contains(&destination)
            }),
            "{}",
            result.source,
        );
    }
}

#[test]
fn fixed_stack_return_tail_duplicates_direct_jumps_with_origins() {
    let result = view(SHARED_RETURN_TAIL);
    let ast = result.ast.as_ref().unwrap();
    assert_eq!(ast.metrics.duplicated_stmts, 4, "{}", result.source);
    structured(&result);
    let tail_origins = [ENTRY + 33, ENTRY + 37];
    for copy in ast
        .stmts
        .iter()
        .filter(|statement| statement.duplicate_of.is_some())
    {
        let original = &ast.stmts[copy.duplicate_of.unwrap().0 as usize];
        assert_eq!(copy.kind, original.kind);
        assert_eq!(copy.origins, original.origins);
        assert_eq!(copy.native_stack_adjust, original.native_stack_adjust);
        assert!(tail_origins.contains(&copy.origins[0].va));
    }
    let (ir, _) = lift_bytes(SHARED_RETURN_TAIL, &[ENTRY], Vec::new());
    let state = |seed| {
        let mut machine = seeded_machine(seed);
        machine.set_register(Gpr::Rcx, u64::from(seed & 1));
        machine.set_register(Gpr::Rdx, u64::from(seed & 2));
        machine
    };
    assert_seeded_execution(&ir, &result, state, |_| ReplayEnd::Return);
    let rendered_c = render_c_code(SHARED_RETURN_TAIL);
    assert_eq!(
        rendered_c.dialect,
        Some(Dialect::C),
        "{}",
        rendered_c.source
    );
    assert_eq!(rendered_c.ast.as_ref().unwrap().metrics.duplicated_stmts, 4);
    assert_eq!(
        rendered_c.control_flow.unwrap().gotos,
        3,
        "{}",
        rendered_c.source
    );
    assert_seeded_execution(&ir, &rendered_c, state, |_| ReplayEnd::Return);
}

#[test]
fn fixed_stack_return_tail_needs_fallthrough_and_no_interior_entry() {
    let mut interior = SHARED_RETURN_TAIL.to_vec();
    interior[20] = 16; // The first arm jumps directly to ret at 37.
    let mut no_fallthrough = SHARED_RETURN_TAIL.to_vec();
    no_fallthrough[20] += 2;
    no_fallthrough[27] += 2;
    no_fallthrough.splice(33..33, [0xeb, 0]);
    for control in [interior, no_fallthrough] {
        let result = view(&control);
        assert_eq!(result.ast.unwrap().metrics.duplicated_stmts, 0);
    }
}

#[test]
fn fixed_stack_return_tail_keeps_a_jump_with_shortcut_reads() {
    use super::{ImportSlots, Renderer, render_with_imports};
    use crate::ir::{ShortcutReads, SnapshotRead, Width};

    let jump = ENTRY + 19;
    let checked_address = 0x9000;
    let (mut ir, decoded) = lift_bytes(SHARED_RETURN_TAIL, &[ENTRY], Vec::new());
    ir.shortcut_reads.push(ShortcutReads {
        jump_va: jump,
        reads: vec![SnapshotRead {
            va: checked_address,
            width: Width::W8,
            bits: 0,
        }],
    });
    let mut machine = seeded_machine(0);
    machine.map_memory(checked_address, vec![1], false).unwrap();
    assert!(matches!(
        machine.run(&ir, 256),
        Err(EvalError::ChangedShortcutRead { jump_va, .. }) if jump_va == jump
    ));

    let (frame, stack) = crate::ir::frame::recover(&ir, Ok(None), Cancellation::NEVER).unwrap();
    let (result, _) = render_with_imports(
        "func_1000",
        &ir,
        (&frame, &stack),
        &decoded,
        None,
        (&ImportSlots::default(), Some(Renderer::Ast), None),
        Cancellation::NEVER,
    )
    .unwrap();
    let ast = result.ast.as_ref().unwrap();
    assert_eq!(ast.metrics.duplicated_stmts, 2, "{}", result.source);
    assert_eq!(result.control_flow.unwrap().gotos, 2, "{}", result.source);
    assert_transfer_at(&result, 19, |kind| {
        matches!(kind, ast::StmtKind::Goto { label, .. }
            if ast.labels[label.0 as usize].va == Some(ENTRY + 33))
    });
}

const STACK_LADDER: &[u8] = &[
    0x48, 0x83, 0xec, 0x18, // sub rsp, 24
    0x89, 0x4c, 0x24, 0x08, // save the selector at entry RSP - 16
    0x83, 0x7c, 0x24, 0x08, 1, 0x74, 0x10, // first probe and arm
    0x83, 0x7c, 0x24, 0x08, 3, 0x74, 0x0e, // second probe and arm
    0x83, 0x7c, 0x24, 0x08, 7, 0x74, 0x0c, // third probe and arm
    0xeb, 0x0f, // default redirect
    0x8d, 0x42, 5, 0xeb, 0x0d, // first arm
    0x8d, 0x42, 9, 0xeb, 0x08, // second arm
    0x8d, 0x42, 11, 0xeb, 0x03, // third arm
    0x8d, 0x42, 13, // default falls through
    0x41, 0x0f, 0x92, 0xc0, // join uses carry from the last executed probe
    0x45, 0x0f, 0xb6, 0xc0, 0x41, 0x03, 0xc0, // add the carry to the arm value
    0x48, 0x83, 0xc4, 0x18, 0xc3,
];

#[test]
fn fixed_stack_ladder_preserves_the_selected_probes_and_join_flags() {
    let result = view(STACK_LADDER);
    structured(&result);
    assert_eq!(
        result.source.matches("} else {").count(),
        3,
        "{}",
        result.source
    );
    let (ir, _) = lift_bytes(STACK_LADDER, &[ENTRY], Vec::new());
    let cases = [(1, 1, 5), (3, 2, 9), (7, 3, 11), (0, 3, 14), (9, 3, 13)];
    let state = |seed: u32| {
        let mut machine = seeded_machine(seed);
        machine.set_register(
            Gpr::Rcx,
            0x1234_5678_0000_0000 | cases[seed as usize % cases.len()].0,
        );
        let selector = machine.register(Gpr::Rsp) - 16;
        machine.watch_memory_reads(selector)
    };
    assert_seeded_execution(&ir, &result, state, |_| ReplayEnd::Return);

    let ast = result.ast.as_ref().unwrap();
    for (seed, (_, reads, arm_value)) in cases.into_iter().enumerate() {
        let seed = seed as u32;
        let before = state(seed);
        let expected = before.register(Gpr::Rdx).wrapping_add(arm_value) & u64::from(u32::MAX);
        let native = state(seed).run(&ir, 256).unwrap();
        let rendered = eval::run(ast, before, 256, Cancellation::NEVER).unwrap();
        assert_eq!(native.machine.watched_memory_read_count(), reads);
        assert_eq!(rendered.machine.watched_memory_read_count(), reads);
        assert_eq!(rendered.return_value, Some(expected));
    }
}

#[test]
fn fixed_stack_ladder_keeps_an_alternate_entry_into_a_later_probe() {
    let mut code = STACK_LADDER[..8].to_vec(); // the frame and selector are ready on both paths
    code.extend([0x45, 0x85, 0xc9, 0x75, 7]); // jump over the first probe
    code.extend_from_slice(&STACK_LADDER[8..]);
    let result = view(&code);
    assert!(result.control_flow.unwrap().gotos > 0, "{}", result.source);
    let (ir, _) = lift_bytes(&code, &[ENTRY], Vec::new());
    let setup = |seed: u32| {
        let mut machine = seeded_machine(seed);
        let alternate = seed & 1 != 0;
        machine.set_register(Gpr::R9, u64::from(alternate));
        machine.set_register(Gpr::Rcx, 1);
        let selector = machine.register(Gpr::Rsp) - 16;
        machine.watch_memory_reads(selector)
    };
    assert_seeded_execution(&ir, &result, setup, |_| ReplayEnd::Return);
    let ast = result.ast.as_ref().unwrap();
    for (seed, reads) in [(0, 1), (1, 2)] {
        let rendered = eval::run(ast, setup(seed), 256, Cancellation::NEVER).unwrap();
        assert_eq!(rendered.machine.watched_memory_read_count(), reads);
    }
}

const TERMINAL_STACK_LADDER: &[u8] = &[
    0x48, 0x83, 0xec, 0x18, 0x89, 0x4c, 0x24, 8, // frame and selector
    0x85, 0xd2, 0x75, 0x41, // bypass the ladder and fall through to the epilogue
    0x83, 0x7c, 0x24, 8, 1, 0x74, 0x17, // four adjacent probes
    0x83, 0x7c, 0x24, 8, 3, 0x74, 0x17, 0x83, 0x7c, 0x24, 8, 5, 0x74, 0x17, 0x83, 0x7c, 0x24, 8, 7,
    0x74, 0x17, 0xeb, 0x1c, // default redirect
    0xb8, 11, 0, 0, 0, 0xeb, 0x21, // each arm jumps to the shared epilogue
    0xb8, 13, 0, 0, 0, 0xeb, 0x1a, 0xb8, 15, 0, 0, 0, 0xeb, 0x13, 0xb8, 17, 0, 0, 0, 0xeb, 0x0c,
    0xb8, 19, 0, 0, 0, 0xeb, 5, 0xb8, 21, 0, 0, 0, // bypass arm falls through
    0x48, 0x83, 0xc4, 0x18, 0xc3,
];

#[test]
fn terminal_stack_ladder_keeps_each_original_return_tail_site() {
    assert_terminal_stack_ladder(
        TERMINAL_STACK_LADDER,
        4,
        10,
        &[
            (1, 0, 1, 11),
            (3, 0, 2, 13),
            (5, 0, 3, 15),
            (7, 0, 4, 17),
            (6, 0, 4, 19),
            (1, 1, 0, 21),
        ],
    );
}

const TERMINAL_SHARED_ARM_LADDER: &[u8] = &[
    0x48, 0x83, 0xec, 0x18, 0x89, 0x4c, 0x24, 8, // frame and selector
    0x85, 0xd2, 0x75, 0x3a, // bypass
    0x83, 0x7c, 0x24, 8, 1, 0x74, 0x17, // first two tests target the first arm
    0x83, 0x7c, 0x24, 8, 3, 0x74, 0x10, 0x83, 0x7c, 0x24, 8, 5, 0x74, 0x10, 0x83, 0x7c, 0x24, 8, 7,
    0x74, 0x10, 0xeb, 0x15, // default redirect
    0xb8, 11, 0, 0, 0, 0xeb, 0x1a, // shared arm
    0xb8, 15, 0, 0, 0, 0xeb, 0x13, 0xb8, 17, 0, 0, 0, 0xeb, 0x0c, 0xb8, 19, 0, 0, 0, 0xeb, 5, 0xb8,
    21, 0, 0, 0, // bypass arm falls through
    0x48, 0x83, 0xc4, 0x18, 0xc3,
];

#[test]
fn terminal_stack_ladder_preserves_short_circuit_reads_for_a_shared_arm() {
    let result = assert_terminal_stack_ladder(
        TERMINAL_SHARED_ARM_LADDER,
        3,
        8,
        &[
            (1, 0, 1, 11),
            (3, 0, 2, 11),
            (5, 0, 3, 15),
            (7, 0, 4, 17),
            (6, 0, 4, 19),
            (1, 1, 0, 21),
        ],
    );
    assert!(result.source.contains("||"), "{}", result.source);
}

fn assert_terminal_stack_ladder(
    code: &[u8],
    nested: usize,
    copies: u32,
    cases: &[(u64, u64, u32, u64)],
) -> DecompiledFunction {
    let result = view(code);
    structured(&result);
    assert_eq!(
        result.source.matches("} else {").count(),
        nested,
        "{}",
        result.source
    );
    let ast = result.ast.as_ref().unwrap();
    assert_eq!(ast.metrics.duplicated_stmts, copies);
    let (ir, _) = lift_bytes(code, &[ENTRY], Vec::new());
    let setup = |seed: u32| {
        let (selector, bypass, _, _) = cases[seed as usize % cases.len()];
        let mut machine = seeded_machine(seed);
        machine.set_register(Gpr::Rcx, selector | 0x1234_5678_0000_0000);
        machine.set_register(Gpr::Rdx, bypass);
        let slot = machine.register(Gpr::Rsp) - 16;
        machine.watch_memory_reads(slot)
    };
    assert_seeded_execution(&ir, &result, setup, |_| ReplayEnd::Return);
    for (index, &(_, _, reads, value)) in cases.iter().enumerate() {
        let native = setup(index as u32).run(&ir, 256).unwrap();
        let rendered = eval::run(ast, setup(index as u32), 256, Cancellation::NEVER).unwrap();
        assert_eq!(native.machine.watched_memory_read_count(), reads);
        assert_eq!(rendered.machine.watched_memory_read_count(), reads);
        assert_eq!(rendered.return_value, Some(value));
    }
    result
}

#[test]
fn terminal_stack_ladder_keeps_an_extra_entry_to_an_arm() {
    for code in [TERMINAL_STACK_LADDER, TERMINAL_SHARED_ARM_LADDER] {
        let mut alternate = code[..8].to_vec();
        alternate.extend([0x45, 0x85, 0xc0, 0x75, 0x22]); // jump to the first arm
        alternate.extend_from_slice(&code[8..]);
        let result = view(&alternate);
        // Both the extra entry and the selector can reach the first arm.
        // The scoped continuation keeps that entry independent of the ladder.
        assert!(!result.source.contains("switch ("), "{}", result.source);
        assert!(
            result.source.contains("} while (!(true));"),
            "{}",
            result.source
        );
        let (ir, _) = lift_bytes(&alternate, &[ENTRY], Vec::new());
        assert_seeded_execution(
            &ir,
            &result,
            |seed| {
                let mut machine = seeded_machine(seed);
                machine.set_register(Gpr::Rcx, u64::from(seed / 2 % 9));
                machine.set_register(Gpr::Rdx, u64::from(seed / 3 % 2));
                machine.set_register(Gpr::R8, u64::from(seed % 2));
                machine
            },
            |_| ReplayEnd::Return,
        );
    }
}

const NESTED_STACK_LADDER: &[u8] = &[
    0x48, 0x83, 0xec, 0x18, 0x89, 0x4c, 0x24, 8, 0x89, 0x54, 0x24, 12, // frame and selectors
    0x83, 0x7c, 0x24, 8, 1, 0x74, 0x17, // outer probes
    0x83, 0x7c, 0x24, 8, 2, 0x74, 0x43, 0x83, 0x7c, 0x24, 8, 3, 0x74, 0x43, 0x83, 0x7c, 0x24, 8, 7,
    0x74, 0x43, 0xeb, 0x48, // outer default
    0x83, 0x7c, 0x24, 12, 1, 0x74, 0x10, // inner probes
    0x83, 0x7c, 0x24, 12, 3, 0x74, 0x10, 0x83, 0x7c, 0x24, 12, 5, 0x74, 0x10, 0xeb,
    0x15, // inner default
    0xb8, 111, 0, 0, 0, 0xeb, 0x2f, // four inner arms jump to the epilogue
    0xb8, 113, 0, 0, 0, 0xeb, 0x28, 0xb8, 115, 0, 0, 0, 0xeb, 0x21, 0xb8, 119, 0, 0, 0, 0xeb, 0x1a,
    0xb8, 2, 0, 0, 0, 0xeb, 0x13, // remaining outer arms
    0xb8, 3, 0, 0, 0, 0xeb, 0x0c, 0xb8, 7, 0, 0, 0, 0xeb, 5, 0xb8, 0xff, 0xff, 0xff,
    0xff, // only the outer default falls through
    0x48, 0x83, 0xc4, 0x18, 0xc3,
];

#[test]
fn nested_stack_ladder_keeps_inner_reads_and_original_tail_sites() {
    let result = view(NESTED_STACK_LADDER);
    structured(&result);
    assert_eq!(
        result.source.matches("} else {").count(),
        7,
        "{}",
        result.source
    );
    let ast = result.ast.as_ref().unwrap();
    assert_eq!(ast.metrics.duplicated_stmts, 14);
    let (ir, _) = lift_bytes(NESTED_STACK_LADDER, &[ENTRY], Vec::new());
    let cases = [
        (1, 1, 1, 111),
        (1, 3, 2, 113),
        (1, 5, 3, 115),
        (1, 6, 3, 119),
        (2, 1, 0, 2),
        (3, 1, 0, 3),
        (7, 1, 0, 7),
        (0, 1, 0, u64::from(u32::MAX)),
    ];
    let setup = |seed: u32| {
        let (outer, inner, _, _) = cases[seed as usize % cases.len()];
        let mut machine = seeded_machine(seed);
        machine.set_register(Gpr::Rcx, outer);
        machine.set_register(Gpr::Rdx, inner);
        let inner_slot = machine.register(Gpr::Rsp) - 12;
        machine.watch_memory_reads(inner_slot)
    };
    assert_seeded_execution(&ir, &result, setup, |_| ReplayEnd::Return);
    for (index, (_, _, reads, value)) in cases.into_iter().enumerate() {
        let native = setup(index as u32).run(&ir, 256).unwrap();
        let rendered = eval::run(ast, setup(index as u32), 256, Cancellation::NEVER).unwrap();
        assert_eq!(native.machine.watched_memory_read_count(), reads);
        assert_eq!(rendered.machine.watched_memory_read_count(), reads);
        assert_eq!(rendered.return_value, Some(value));
    }
}

#[test]
fn nested_stack_ladder_preserves_an_external_entry_to_an_inner_arm() {
    let mut alternate = NESTED_STACK_LADDER[..12].to_vec();
    alternate.extend([0x45, 0x85, 0xc0, 0x75, 0x3c]);
    alternate.extend_from_slice(&NESTED_STACK_LADDER[12..]);
    let result = view(&alternate);
    assert!(
        result.source.contains("} while (!(true));"),
        "{}",
        result.source
    );
    let (ir, _) = lift_bytes(&alternate, &[ENTRY], Vec::new());
    assert_seeded_execution(
        &ir,
        &result,
        |seed| {
            let mut machine = seeded_machine(seed);
            machine.set_register(Gpr::Rcx, u64::from(seed / 2 % 8));
            machine.set_register(Gpr::Rdx, u64::from(seed / 3 % 7));
            machine.set_register(Gpr::R8, u64::from(seed % 2));
            machine
        },
        |_| ReplayEnd::Return,
    );
}

#[test]
fn natural_loops_simple() {
    let (ir, cfg) = graph(PRETEST);
    let analysis = cfg
        .graph
        .analyze(&mut Budget::new(Cancellation::NEVER))
        .unwrap();
    let [natural] = analysis.loops.natural.as_slice() else {
        panic!("expected one natural loop");
    };
    assert_eq!(start(&ir, &cfg, natural.header), 4);
    let starts = |members: &[usize]| {
        members
            .iter()
            .map(|&block| start(&ir, &cfg, block))
            .collect::<Vec<_>>()
    };
    assert_eq!(starts(&natural.members), [4, 8]);
    assert_eq!(starts(&natural.latches), [8]);
    assert_eq!(starts(cfg.graph.successors(natural.header)), [8, 12]);
    structured(&view(PRETEST));
}

#[test]
fn natural_loops_nested() {
    let (ir, cfg) = graph(NESTED);
    let analysis = cfg
        .graph
        .analyze(&mut Budget::new(Cancellation::NEVER))
        .unwrap();
    let loops = &analysis.loops.natural;
    assert_eq!(loops.len(), 2);
    let outer = loops
        .iter()
        .position(|item| start(&ir, &cfg, item.header) == 0)
        .unwrap();
    let inner = loops
        .iter()
        .find(|item| start(&ir, &cfg, item.header) == 4)
        .unwrap();
    assert_eq!(inner.parent, Some(outer));
    let starts = |members: &[usize]| {
        members
            .iter()
            .map(|&block| start(&ir, &cfg, block))
            .collect::<Vec<_>>()
    };
    assert_eq!(starts(&loops[outer].members), [0, 4, 8, 12]);
    assert_eq!(starts(&inner.members), [4, 8]);
    structured(&view(NESTED));
}

#[test]
fn post_order_entry_is_last() {
    let (ir, cfg) = graph(DIAMOND);
    let order = cfg
        .graph
        .post_order(&mut Budget::new(Cancellation::NEVER))
        .unwrap();
    let mut addresses: Vec<_> = order
        .into_iter()
        .map(|block| start(&ir, &cfg, block))
        .collect();
    assert_eq!(addresses.first(), Some(&17));
    assert_eq!(addresses.last(), Some(&0));
    addresses.sort_unstable();
    assert_eq!(addresses, [0, 5, 12, 17]);
    structured(&view(DIAMOND));
}

#[test]
fn post_order_empty() {
    let (ir, _) = lift_bytes(&[], &[ENTRY], Vec::new());
    let layout = Layout::new(&ir, Cancellation::NEVER).unwrap();
    // The native graph has no root when a lift is empty.
    assert!(matches!(
        BlockGraph::from_layout(&layout, &mut Budget::new(Cancellation::NEVER)),
        Err(Error::MissingEntry)
    ));
    structured(&view(&[]));
}

#[test]
fn immediate_post_dominators_diamond() {
    let (ir, cfg) = graph(DIAMOND);
    let analysis = cfg
        .graph
        .analyze(&mut Budget::new(Cancellation::NEVER))
        .unwrap();
    for block in 0..3 {
        let immediate = analysis.post_dominators.immediate(block).unwrap();
        assert_eq!(start(&ir, &cfg, immediate), 17);
    }
    structured(&view(DIAMOND));
}

#[test]
fn if_then_else_diamond() {
    let result = view(DIAMOND);
    structured(&result);
    assert_eq!(result.source.matches("} else {").count(), 1);
    assert!(line_at(&result, 3).starts_with("if ("));
    assert_eq!(line_at(&result, 5), "eax = 0x2;");
    assert_eq!(line_at(&result, 12), "eax = 0x3;");
    assert!(line_at(&result, 17).starts_with("return"));
}

#[test]
fn if_then_no_else() {
    let result = view(IF_THEN);
    structured(&result);
    assert!(line_at(&result, 4).starts_with("if ("));
    assert_eq!(line_at(&result, 6), "eax = 0x1;");
    assert!(!result.source.contains("else"));
}

#[test]
fn seeded_structuring_shapes_match_native_ir() {
    const STACK: u64 = 0x8000;
    let mut edi_diamond = DIAMOND.to_vec();
    edi_diamond[1] = 0xff;
    let mut outer_continue = OUTER_BREAK;
    outer_continue[14] = 0xf1;

    for (name, code) in [
        ("diamond", DIAMOND),
        ("if_then", IF_THEN),
        ("pretest", PRETEST),
        ("entry_pretest", &PRETEST[4..]),
        ("posttest", POSTTEST),
        ("nested", NESTED),
        ("break", BREAK_LOOP),
        ("outer_break", OUTER_BREAK.as_slice()),
        ("outer_continue", outer_continue.as_slice()),
        ("irreducible", IRREDUCIBLE),
        ("edi_diamond", edi_diamond.as_slice()),
    ] {
        let (ir, _) = lift_bytes(code, &[ENTRY], Vec::new());
        let evidence = view(code);
        let ast = evidence.ast.as_ref().unwrap();
        let state = |rax, rcx, rdx, rdi| {
            let mut machine = Machine::strict().with_memory_write_trace();
            machine.map_stack(STACK, 32, STACK + 16, ENTRY - 1).unwrap();
            machine.set_register(Gpr::Rax, rax);
            machine.set_register(Gpr::Rcx, rcx);
            machine.set_register(Gpr::Rdx, rdx);
            machine.set_register(Gpr::Rdi, rdi);
            machine
        };
        for seed in 0..64_u64 {
            let bits = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
            let mut rax = bits;
            let mut rcx = bits % 7 + u64::from(name == "posttest");
            let mut rdx = (bits >> 32) % 7;
            if name == "irreducible" {
                rcx = seed & 1;
                if seed & 2 == 0 {
                    rax = 0;
                } else {
                    rdx = 0;
                }
            }
            if name == "outer_continue" {
                // The labeled continue keeps both loop counters unchanged.
                rdx = 0;
            }
            let input = || state(rax, rcx, rdx, (bits >> 24) % 7);
            let reference = input()
                .run(&ir, 4096)
                .unwrap_or_else(|error| panic!("{name} seed {seed}: {error}"));
            let actual = eval::run(ast, input(), 4096, Cancellation::NEVER)
                .unwrap_or_else(|error| panic!("{name} seed {seed}: {error}\n{}", evidence.source));
            let expected_return = ast
                .signature
                .integer_result
                .map(|width| reference.machine.register(Gpr::Rax) & width.mask());
            assert_eq!(actual.return_value, expected_return, "{name} seed {seed}");
            for register in [Gpr::Rax, Gpr::Rcx, Gpr::Rdx, Gpr::Rsp] {
                assert_eq!(
                    actual.machine.register(register),
                    reference.machine.register(register),
                    "{name} seed {seed} {register:?}"
                );
            }
            assert_eq!(actual.return_address, Some(reference.return_address));
            assert_eq!(actual.branches, reference.branches, "{name} seed {seed}");
            assert_eq!(actual.machine.flags, reference.machine.flags);
            assert_eq!(
                actual.machine.memory_writes(),
                reference.machine.memory_writes()
            );
        }
        if name == "outer_continue" {
            assert!(matches!(
                state(0, 1, 1, 0).run(&ir, 128),
                Err(EvalError::StepBudget(_))
            ));
            assert!(matches!(
                eval::run(ast, state(0, 1, 1, 0), 128, Cancellation::NEVER),
                Err(eval::Error::StepBudget(128))
            ));
        }
    }
}

#[test]
fn while_pretest() {
    let result = view(&PRETEST[4..]);
    structured(&result);
    assert_eq!(
        result
            .source
            .lines()
            .filter(|line| line.trim_start().starts_with("while ("))
            .count(),
        1
    );
    assert!(line_at(&result, 4).contains("ecx = sub32"));
    assert!(line_at(&result, 8).starts_with("return"));
}

fn rotated_conditional_body(early_exit: bool) -> Vec<u8> {
    let mut code = vec![
        0x31, 0xc0, 0xeb, 2, // initialize and jump to test at 6
        0xff, 0xc9, // update at 4
        0x85, 0xc9, 0x74, 13, // test at 6; je follow at 23
        0x01, 0xc8, 0x39, 0xd1, 0x75, 5, // body at 10; jne latch at 21
        0x83, 0xc0, 7, // private arm at 16
    ];
    code.extend(if early_exit { [0xeb, 2] } else { [0x90, 0x90] });
    code.extend([0xeb, 0xed, 0xc3]); // latch at 21; jmp update; follow at 23
    code
}

#[test]
fn rotated_loop_preserves_conditional_body_paths() {
    for early_exit in [false, true] {
        let code = rotated_conditional_body(early_exit);
        let (ir, _) = lift_bytes(&code, &[ENTRY], Vec::new());
        let evidence = view(&code);
        let c = render_c_code(&code);
        assert_eq!(c.dialect, Some(Dialect::C), "{}", c.source);
        for result in [evidence, c] {
            structured(&result);
            assert!(result.source.contains("while ("));
            if early_exit {
                assert_eq!(line_at(&result, 19), "break;");
            }
            assert_seeded_execution(
                &ir,
                &result,
                |seed| {
                    let mut machine = seeded_machine(seed);
                    machine.set_register(Gpr::Rcx, u64::from(seed % 13));
                    machine.set_register(Gpr::Rdx, u64::from(seed % 17));
                    machine
                },
                |_| ReplayEnd::Return,
            );
        }
    }
}

const ROTATED_REGION: &[u8] = &[
    0x31, 0xc0, 0xeb, 2, // initialize and skip the first update
    0xff, 0xc9, // update at 4
    0x85, 0xc9, 0x74, 23, // test at 6; return at 33
    0x01, 0xc8, 0x85, 0xd2, 0x74, 0xf4, // body, with an early jump to update
    0x83, 0xfa, 1, 0x74, 5, // select the second arm at 26
    0x83, 0xc0, 7, 0xeb, 5, // first arm jumps to the common latch
    0x83, 0xc0, 11, 0xeb, 0, // second arm reaches the same latch
    0xeb, 0xe3, 0xc3, // latch at 31 jumps back to the update
];

#[test]
fn rotated_region_keeps_the_update_on_the_continue_path() {
    let (ir, _) = lift_bytes(ROTATED_REGION, &[ENTRY], Vec::new());
    let evidence = view(ROTATED_REGION);
    let c = render_c_code(ROTATED_REGION);
    assert_eq!(c.dialect, Some(Dialect::C), "{}", c.source);
    assert!(
        evidence.source.contains("} while (({"),
        "{}",
        evidence.source
    );
    assert!(c.source.contains("} while (("), "{}", c.source);
    assert!(!c.source.contains("} while (({"), "{}", c.source);
    assert!(c.source.contains("\n    ));"), "{}", c.source);
    for result in [evidence, c] {
        assert!(result.source.contains("continue;"), "{}", result.source);
        assert_seeded_execution(
            &ir,
            &result,
            |seed| {
                let mut machine = seeded_machine(seed);
                machine.set_register(Gpr::Rcx, u64::from(seed % 13));
                machine.set_register(Gpr::Rdx, u64::from(seed % 3));
                machine
            },
            |_| ReplayEnd::Return,
        );
    }
}

#[test]
fn rotated_region_keeps_an_alternate_entry_to_the_update_or_body() {
    for target in [4, 16] {
        let mut code = vec![0x45, 0x85, 0xc0, 0x75, target]; // alternate native entry
        code.extend_from_slice(ROTATED_REGION);
        let rendered = view(&code);
        assert!(
            !rendered.source.contains("} while (({"),
            "{}",
            rendered.source
        );
        assert!(
            line_at(&rendered, 7).starts_with("goto "),
            "{}",
            rendered.source
        );
    }
}

#[test]
fn rotated_loop_keeps_an_independent_entry_to_the_arm() {
    let mut code = vec![0x45, 0x85, 0xc0, 0x75, 16]; // jne the private arm
    code.extend(rotated_conditional_body(true));
    let (ir, _) = lift_bytes(&code, &[ENTRY], Vec::new());
    let result = view(&code);
    // Evidence can expose the alternate entry as fallthrough past the
    // conditional. The loop's separate entry and both native paths still matter.
    assert!(line_at(&result, 21).contains("eax = add32"));
    assert!(line_at(&result, 7).starts_with("goto "));
    assert_seeded_execution(
        &ir,
        &result,
        |seed| {
            let mut machine = seeded_machine(seed);
            machine.set_register(Gpr::R8, u64::from(seed % 2));
            machine.set_register(Gpr::Rcx, u64::from(seed % 13));
            machine.set_register(Gpr::Rdx, u64::from(seed % 17));
            machine
        },
        |_| ReplayEnd::Return,
    );
}

#[test]
fn rotated_loop_keeps_shortcut_bearing_entry_and_latch_jumps() {
    use super::{ImportSlots, Renderer, render_with_imports};
    use crate::ir::{ShortcutReads, SnapshotRead, Width};

    let linear = [
        0x31, 0xc0, 0xeb, 2, // initialize and jump to test at 6
        0xff, 0xc9, 0x85, 0xc9, 0x74, 4, // update, test, and jump to follow at 14
        0x01, 0xc8, 0xeb, 0xf6, 0xc3, // body, latch at 12, and return
    ];
    let conditional = rotated_conditional_body(true);
    for (code, latch) in [(linear.as_slice(), 12), (conditional.as_slice(), 21)] {
        structured(&view(code));
        for jump in [2, latch] {
            let (mut ir, decoded) = lift_bytes(code, &[ENTRY], Vec::new());
            ir.shortcut_reads.push(ShortcutReads {
                jump_va: ENTRY + jump,
                reads: vec![SnapshotRead {
                    va: 0x9000,
                    width: Width::W8,
                    bits: 0,
                }],
            });
            let (frame, stack) =
                crate::ir::frame::recover(&ir, Ok(None), Cancellation::NEVER).unwrap();
            let (result, _) = render_with_imports(
                "func_1000",
                &ir,
                (&frame, &stack),
                &decoded,
                None,
                (&ImportSlots::default(), Some(Renderer::Ast), None),
                Cancellation::NEVER,
            )
            .unwrap();
            assert!(line_at(&result, jump).starts_with("goto "));
        }
    }
}

#[test]
fn do_while_posttest() {
    let result = view(POSTTEST);
    structured(&result);
    assert_eq!(result.source.matches("do {").count(), 1);
    assert!(line_at(&result, 2).contains("eax = add32"));
    assert!(line_at(&result, 6).contains("ecx = sub32"));
    assert!(line_at(&result, 8).starts_with("} while ("));
}

const SHARED_LATCH: [u8; 41] = [
    0x33, 0xc0, // xor eax, eax
    0x83, 0xc0, 3, 0xff, 0xc9, 0x85, 0xd2, 0x75, 6, // header at 2
    0x85, 0xc9, 0x74, 9, 0xeb, 17, // branch to first exit or jump to latch
    0x83, 0xf9, 2, 0x76, 7, 0xeb, 10, // second path, another jump to latch
    0x83, 0xc0, 7, 0xeb, 7, // physical exit at 0x24
    0x83, 0xc0, 9, 0xeb, 3, // distinct exit at 0x25
    0xeb, 0xde, 0xc3, 0x83, 0xc0, 11, 0xc3, // latch at 0x22, two returns
];

fn pretest_with_shared_latch(effects: bool) -> Vec<u8> {
    let mut code = SHARED_LATCH.to_vec();
    code[0x23] -= 4; // the back edge targets the inserted test
    if effects {
        code[0x1c] += 3;
        code[0x21] += 3;
        code[0x23] -= 3;
        code.splice(0x22..0x22, [0x83, 0xc0, 11]); // add eax, 11 at the latch
    }
    code.splice(2..2, [0x85, 0xc9, 0x74, if effects { 0x25 } else { 0x22 }]);
    code
}

#[test]
fn pretest_loop_resumes_through_a_pure_shared_latch() {
    for effects in [false, true] {
        let code = pretest_with_shared_latch(effects);
        let (ir, _) = lift_bytes(&code, &[ENTRY], Vec::new());
        let c = render_c_code(&code);
        assert_eq!(c.dialect, Some(Dialect::C), "{}", c.source);
        for result in [view(&code), c] {
            assert!(result.source.contains("while ("), "{}", result.source);
            for jump in [0x13, 0x1a] {
                if effects {
                    assert_exit_at(&result, jump);
                } else {
                    assert_continue_at(&result, jump);
                }
            }
            assert_seeded_execution(
                &ir,
                &result,
                |seed| {
                    let mut machine = seeded_machine(seed);
                    machine.set_register(Gpr::Rcx, u64::from(seed / 2 % 13));
                    machine.set_register(Gpr::Rdx, u64::from(seed % 2));
                    machine
                },
                |_| ReplayEnd::Return,
            );
        }
    }
}

#[test]
fn pretest_loop_keeps_a_latch_transfer_with_snapshot_reads() {
    use super::{ImportSlots, Renderer, render_with_imports};
    use crate::ir::{ShortcutReads, SnapshotRead, Width};

    let (mut ir, decoded) = lift_bytes(&pretest_with_shared_latch(false), &[ENTRY], Vec::new());
    ir.shortcut_reads.push(ShortcutReads {
        jump_va: ENTRY + 0x1a,
        reads: vec![SnapshotRead {
            va: 0x9000,
            width: Width::W8,
            bits: 0,
        }],
    });
    let (frame, stack) = crate::ir::frame::recover(&ir, Ok(None), Cancellation::NEVER).unwrap();
    let (result, _) = render_with_imports(
        "func_1000",
        &ir,
        (&frame, &stack),
        &decoded,
        None,
        (&ImportSlots::default(), Some(Renderer::Ast), None),
        Cancellation::NEVER,
    )
    .unwrap();
    assert_continue_at(&result, 0x13);
    assert!(line_at(&result, 0x1a).starts_with("goto "));
}

#[test]
fn shared_latch_encloses_multiple_body_paths_and_keeps_distinct_exits() {
    for extra_exit in [false, true] {
        let mut code = SHARED_LATCH;
        if !extra_exit {
            code[0x21] = 2;
        }
        let evidence = view(&code);
        let c = render_c_code(&code);
        assert_eq!(c.dialect, Some(Dialect::C), "{}", c.source);
        let (ir, _) = lift_bytes(&code, &[ENTRY], Vec::new());
        for result in [evidence, c] {
            assert_continue_at(&result, 0xf);
            assert_continue_at(&result, 0x16);
            assert_break_at(&result, 0x1b);
            if extra_exit {
                assert_exit_at(&result, 0x20);
            } else {
                assert_break_at(&result, 0x20);
            }
            assert_seeded_execution(
                &ir,
                &result,
                |seed| {
                    let mut machine = seeded_machine(seed);
                    machine.set_register(Gpr::Rcx, u64::from(seed / 2 % 13 + 1));
                    machine.set_register(Gpr::Rdx, u64::from(seed % 2));
                    machine
                },
                |_| ReplayEnd::Return,
            );
        }
    }
}

const NESTED_LATCH_EXIT: &[u8] = &[
    0x33, 0xc0, 0x83, 0xc0, 3, 0xff, 0xc9, 0x85, 0xd2, 0x75, 6, // outer head
    0x85, 0xc9, 0x74, 9, 0xeb, 0x2c, // inner entry or outer latch
    0x83, 0xf9, 2, 0x76, 0x22, 0xeb, 0x25, // alternate exit or outer latch
    0x41, 0xba, 2, 0, 0, 0, 0x45, 0x85, 0xd2, 0x74, 0x10, // inner loop test
    0x41, 0x83, 0xf8, 1, 0x75, 5, 0x83, 0xc0, 7, 0xeb, 0x11, // inner jump to outer follow
    0x41, 0xff, 0xca, 0xeb, 0xeb, // inner latch
    0x83, 0xc0, 9, 0xeb, 7, 0x83, 0xc0, 11, 0xeb, 6, // separate exit arms
    0xeb, 0xc3, 0x83, 0xc0, 13, 0xc3, 0x83, 0xc0, 17, 0xc3, // outer latch and two returns
];

const SPARSE_POST_TEST: &[u8] = &[
    0x33, 0xc0, 0x45, 0x85, 0xc0, 0x74, 0x18, 0x85, 0xc9, 0x74, 0x14, // entry or bypass
    0x83, 0xc0, 3, 0x85, 0xd2, 0x75, 0x11, 0x83, 0xc0, 5, // hot body
    0x83, 0xc0, 7, 0xff, 0xc9, 0x75, 0xef, // latch and loop test
    0x83, 0xc0, 11, 0x83, 0xc0, 13, 0xc3, // exit corridor and bypass
    0x83, 0xc0, 17, 0xeb, 0xed, // cold body
];

#[test]
fn sparse_post_test_preserves_hot_cold_and_bypass_paths() {
    let (ir, _) = lift_bytes(SPARSE_POST_TEST, &[ENTRY], Vec::new());
    let c = render_c_code(SPARSE_POST_TEST);
    assert_eq!(c.dialect, Some(Dialect::C), "{}", c.source);
    for result in [view(SPARSE_POST_TEST), c] {
        let source = &result.source;
        assert!(source.contains("do {"), "{source}");
        assert_eq!(line_at(&result, 0x26), "continue;");
        assert_eq!(source.matches("continue;").count(), 2, "{source}");
        assert!(line_at(&result, 0x15).contains("0x7"), "{source}");
        check_sparse_paths(&ir, &result);
    }
}

#[test]
fn sparse_post_test_keeps_edges_with_an_external_entry_or_extra_exit() {
    let mut bypass = SPARSE_POST_TEST.to_vec();
    bypass[6] = 0x0e; // A new entry directly to the latch.
    let mut extra_exit = SPARSE_POST_TEST.to_vec();
    extra_exit.splice(0x26.., [0x45, 0x85, 0xc9, 0x75, 0xf4, 0xeb, 0xe8]);
    for code in [bypass, extra_exit] {
        let replay = view(&code);
        let source = &replay.source;
        assert!(!source.contains("continue;"), "{source}");
        let (ir, _) = lift_bytes(&code, &[ENTRY], Vec::new());
        check_sparse_paths(&ir, &replay);
    }
}

#[test]
fn sparse_post_test_preserves_snapshot_reads_on_a_latch_jump() {
    use super::{ImportSlots, Renderer, render_with_imports};
    use crate::ir::{ShortcutReads, SnapshotRead, Width};

    let (mut ir, decoded) = lift_bytes(SPARSE_POST_TEST, &[ENTRY], Vec::new());
    ir.shortcut_reads.push(ShortcutReads {
        jump_va: ENTRY + 0x26,
        reads: vec![SnapshotRead {
            va: 0x9000,
            width: Width::W8,
            bits: 0,
        }],
    });
    let (frame, stack) = crate::ir::frame::recover(&ir, Ok(None), Cancellation::NEVER).unwrap();
    let (result, _) = render_with_imports(
        "func_1000",
        &ir,
        (&frame, &stack),
        &decoded,
        None,
        (&ImportSlots::default(), Some(Renderer::Ast), None),
        Cancellation::NEVER,
    )
    .unwrap();
    assert!(line_at(&result, 0x26).starts_with("goto "));
}

fn check_sparse_paths(ir: &Function, result: &DecompiledFunction) {
    assert_seeded_execution(
        ir,
        result,
        |seed| {
            let mut machine = seeded_machine(seed);
            let bypass = seed / 2 % 2;
            machine.set_register(Gpr::Rcx, u64::from(seed / 8 + (bypass ^ 1)));
            machine.set_register(Gpr::Rdx, u64::from(seed % 2));
            machine.set_register(Gpr::R8, u64::from(bypass));
            machine.set_register(Gpr::R9, u64::from(seed / 4 % 2));
            machine
        },
        |_| ReplayEnd::Return,
    );
}

const SHARED_LOOP_TAIL: &[u8] = &[
    0x33, 0xc0, 0x85, 0xc9, 0x74, 0x27, // entry or bypass
    0x83, 0xc0, 3, 0x85, 0xd2, 0x74, 0x0a, 0x45, 0x85, 0xc0, 0x74, 0x0a, // dispatch
    0x83, 0xc0, 5, 0xeb, 0x0a, 0x83, 0xc0, 11, 0xeb, 5, 0x83, 0xc0, 13, 0xeb, 0, // arms
    0x83, 0xc0, 7, 0xff, 0xc9, 0x74, 9, 0x83, 0xc0, 1, 0xeb, 0xd9, // effectful tail
    0x83, 0xc0, 17, 0xc3, 0x83, 0xc0, 19, 0xc3, // separate exits
];

#[test]
fn shared_loop_tail_runs_once_at_each_join() {
    let (ir, _) = lift_bytes(SHARED_LOOP_TAIL, &[ENTRY], Vec::new());
    let c = render_c_code(SHARED_LOOP_TAIL);
    assert_eq!(c.dialect, Some(Dialect::C), "{}", c.source);
    for result in [view(SHARED_LOOP_TAIL), c] {
        for jump in [0x15, 0x1a, 0x1f] {
            assert_break_at(&result, jump);
        }
        assert!(line_at(&result, 0x21).contains("0x7"), "{}", result.source);
        check_shared_tail_paths(&ir, &result);
    }
}

#[test]
fn shared_loop_tail_keeps_transfers_when_the_suffix_reenters_the_prefix() {
    let mut code = SHARED_LOOP_TAIL.to_vec();
    code[5] += 5;
    code[0x27] += 5;
    code[0x2c] -= 5;
    code.splice(0x28..0x28, [0x83, 0xf9, 1, 0x74, 0xea]);
    let (ir, _) = lift_bytes(&code, &[ENTRY], Vec::new());
    let result = view(&code);
    assert!(
        line_at(&result, 0x15).starts_with("goto "),
        "{}",
        result.source
    );
    check_shared_tail_paths(&ir, &result);
}

#[test]
fn shared_loop_tail_keeps_transfers_with_snapshot_reads() {
    use super::{ImportSlots, Renderer, render_with_imports};
    use crate::ir::{ShortcutReads, SnapshotRead, Width};

    let (mut ir, decoded) = lift_bytes(SHARED_LOOP_TAIL, &[ENTRY], Vec::new());
    ir.shortcut_reads.push(ShortcutReads {
        jump_va: ENTRY + 0x1a,
        reads: vec![SnapshotRead {
            va: 0x9000,
            width: Width::W8,
            bits: 0,
        }],
    });
    let (frame, stack) = crate::ir::frame::recover(&ir, Ok(None), Cancellation::NEVER).unwrap();
    let (result, _) = render_with_imports(
        "func_1000",
        &ir,
        (&frame, &stack),
        &decoded,
        None,
        (&ImportSlots::default(), Some(Renderer::Ast), None),
        Cancellation::NEVER,
    )
    .unwrap();
    assert!(
        line_at(&result, 0x1a).starts_with("goto "),
        "{}",
        result.source
    );
    assert_break_at(&result, 0x15);
}

fn check_shared_tail_paths(ir: &Function, result: &DecompiledFunction) {
    assert_seeded_execution(
        ir,
        result,
        |seed| {
            let mut machine = seeded_machine(seed);
            machine.set_register(Gpr::Rcx, u64::from(seed / 4));
            machine.set_register(Gpr::Rdx, u64::from(seed % 2));
            machine.set_register(Gpr::R8, u64::from(seed / 2 % 2));
            machine
        },
        |_| ReplayEnd::Return,
    );
}

const LOCAL_FORWARD_JOIN: &[u8] = &[
    0x33, 0xc0, 0x85, 0xc9, 0x74, 0x1f, // pretested loop
    0x85, 0xd2, 0x74, 0x0a, 0x45, 0x85, 0xc0, 0x74, 0x0a, // dispatch
    0x83, 0xc0, 5, 0xeb, 0x0a, 0x83, 0xc0, 11, 0xeb, 5, 0x83, 0xc0, 13, 0xeb, 0, // arms
    0x83, 0xc0, 7, 0xff, 0xc9, 0xeb, 0xdd, // join and back edge
    0x83, 0xc0, 17, 0xc3, // exit
];

const MULTI_REGION_ARM: &[u8] = &[
    0x31, 0xc0, // xor eax,eax
    0x85, 0xc9, // test ecx,ecx
    0x74, 0x07, // jz follow
    0x85, 0xd2, // test edx,edx
    0x74, 0x07, // jz side_exit
    0x83, 0xc0, 0x05, // add eax,5
    0x83, 0xc0, 0x11, // follow: add eax,17
    0xc3, // ret
    0x83, 0xc0, 0x0b, // side_exit: add eax,11
    0xc3, // ret
];

#[test]
fn multi_region_conditional_arm_keeps_the_internal_paths() {
    let (ir, _) = lift_bytes(MULTI_REGION_ARM, &[ENTRY], Vec::new());
    let c = render_c_code(MULTI_REGION_ARM);
    assert_eq!(c.dialect, Some(Dialect::C), "{}", c.source);
    for result in [view(MULTI_REGION_ARM), c] {
        assert!(
            !result
                .source
                .contains(&format!("goto L_{:x};", ENTRY + 0x0d)),
            "{}",
            result.source
        );
        check_conditional_arm_paths(&ir, &result);
    }
}

#[test]
fn multi_region_conditional_arm_keeps_an_external_entry() {
    let mut code = MULTI_REGION_ARM.to_vec();
    code.splice(2..2, [0x45, 0x85, 0xc0, 0x75, 0x06, 0xff, 0xc0]);
    let (ir, _) = lift_bytes(&code, &[ENTRY], Vec::new());
    let result = view(&code);
    check_conditional_arm_paths(&ir, &result);
}

fn check_conditional_arm_paths(ir: &Function, result: &DecompiledFunction) {
    assert_seeded_execution(
        ir,
        result,
        |seed| {
            let mut machine = seeded_machine(seed);
            for (bit, register) in [Gpr::Rcx, Gpr::Rdx, Gpr::R8, Gpr::R9]
                .into_iter()
                .enumerate()
            {
                machine.set_register(register, u64::from(seed >> bit & 1));
            }
            machine
        },
        |_| ReplayEnd::Return,
    );
}

const PAIRED_FORWARD_ARMS: &[u8] = &[
    0x33, 0xc0, 0x85, 0xc9, 0x74, 0x09, // test the arm selector
    0x85, 0xd2, 0x74, 0x11, // false arm's side exit
    0x83, 0xc0, 0x05, 0xeb, 0x08, // false arm's effect and jump to the join
    0x45, 0x85, 0xc0, 0x74, 0x0b, // true arm's side exit
    0x83, 0xc0, 0x07, // true arm falls through
    0x83, 0xc0, 0x11, 0xc3, // join
    0x83, 0xc0, 0x0d, 0xc3, // false arm's side exit
    0x83, 0xc0, 0x0b, 0xc3, // true arm's side exit
];

#[test]
fn paired_forward_arms_preserve_the_join_and_side_exits() {
    let (ir, _) = lift_bytes(PAIRED_FORWARD_ARMS, &[ENTRY], Vec::new());
    let c = render_c_code(PAIRED_FORWARD_ARMS);
    assert_eq!(c.dialect, Some(Dialect::C), "{}", c.source);
    for result in [view(PAIRED_FORWARD_ARMS), c] {
        assert!(
            result.source.matches("goto ").count() <= 2,
            "{}",
            result.source
        );
        assert!(result.source.contains("} else {"), "{}", result.source);
        check_conditional_arm_paths(&ir, &result);
    }
}

#[test]
fn paired_forward_arms_keep_an_independent_entry() {
    let mut code = PAIRED_FORWARD_ARMS.to_vec();
    code[0x13] += 5;
    code.splice(0x1b..0x1b, [0x45, 0x85, 0xc9, 0x75, 0xef]);
    let (ir, _) = lift_bytes(&code, &[ENTRY], Vec::new());
    let result = view(&code);
    assert_eq!(result.control_flow.unwrap().gotos, 3, "{}", result.source);
    assert!(
        line_at(&result, 0x0d).starts_with("goto "),
        "{}",
        result.source
    );
    let ast = result.ast.as_ref().unwrap();
    for jump in [0x04, 0x1e] {
        assert_transfer_at(&result, jump, |kind| {
            matches!(kind, ast::StmtKind::Goto { label, .. }
                if ast.labels[label.0 as usize].va == Some(ENTRY + 0x0f))
        });
    }
    check_conditional_arm_paths(&ir, &result);
}

#[test]
fn terminal_conditional_arm_preserves_the_return_and_side_exit() {
    let code = [
        0x33, 0xc0, 0x85, 0xc9, 0x74, 0x08, // skip the first arm when ECX is zero
        0x85, 0xd2, 0x74, 0x0d, // edge from the first arm to the shared return
        0x83, 0xc0, 0x07, 0xc3, // first arm returns seven
        0x45, 0x85, 0xc0, 0x74, 0x04, // second arm can use the same shared return
        0x83, 0xc0, 0x0b, 0xc3, // otherwise return eleven
        0x83, 0xc0, 0x0d, 0xc3, // shared return of thirteen
    ];
    let (ir, _) = lift_bytes(&code, &[ENTRY], Vec::new());
    let c = render_c_code(&code);
    assert_eq!(c.dialect, Some(Dialect::C), "{}", c.source);
    for result in [view(&code), c] {
        assert!(
            !result
                .source
                .contains(&format!("goto L_{:x};", ENTRY + 0x0e)),
            "{}",
            result.source
        );
        assert_exit_at(&result, 8);
        check_conditional_arm_paths(&ir, &result);
    }
}

#[test]
fn terminal_conditional_arm_keeps_the_reentry_after_the_guard() {
    let code = [
        0x33, 0xc0, 0x85, 0xc9, 0x74, 0x08, // skip to the second arm
        0x85, 0xd2, 0x74, 0x09, // side exit
        0x83, 0xc0, 0x07, 0xc3, // independent entry after the guard
        0x45, 0x85, 0xc0, 0x75, 0xf7, // second arm can re-enter the first
        0x83, 0xc0, 0x0d, 0xc3, // return thirteen
    ];
    let (ir, _) = lift_bytes(&code, &[ENTRY], Vec::new());
    let result = view(&code);
    assert!(
        result
            .source
            .contains(&format!("goto L_{:x};", ENTRY + 0x0e))
    );
    assert!(
        result
            .source
            .contains(&format!("goto L_{:x};", ENTRY + 0x0a))
    );
    check_conditional_arm_paths(&ir, &result);
}

#[test]
fn terminal_backward_condition_remains_the_loop_test() {
    let (ir, _) = lift_bytes(TERMINAL_BACKWARD_CONDITION, &[ENTRY], Vec::new());
    let result = view(TERMINAL_BACKWARD_CONDITION);
    structured(&result);
    assert!(
        result.source.contains("} while (!flags.ZF);"),
        "{}",
        result.source
    );
    assert!(
        result.source.contains("break enclosing_loop_"),
        "{}",
        result.source
    );
    assert_seeded_execution(&ir, &result, repeat_comparison_input, |_| ReplayEnd::Return);
}

#[test]
fn terminal_backward_condition_keeps_an_independent_entry_into_its_body() {
    let mut code = vec![0x0f, 0xb6, 0x02, 0x45, 0x85, 0xc9, 0x75, 0x14];
    code.extend_from_slice(TERMINAL_BACKWARD_CONDITION);
    let (ir, _) = lift_bytes(&code, &[ENTRY], Vec::new());
    let result = view(&code);
    assert_eq!(
        result.source.matches("/* multi-entry loop */").count(),
        2,
        "{}",
        result.source
    );
    assert_seeded_execution(&ir, &result, repeat_comparison_input, |_| ReplayEnd::Return);
}

const TERMINAL_BACKWARD_CONDITION: &[u8] = &[
    0x49, 0x8b, 0xc0, 0x49, 0xff, 0xc8, 0x48, 0x85, 0xc0, 0x75, 1, 0xc3, // empty range
    0x80, 0x39, 0, 0x74, 0x1e, // initial left-byte guard
    0x0f, 0xb6, 0x02, 0x84, 0xc0, 0x74, 0x17, // right-byte guard
    0x4d, 0x85, 0xc0, 0x74, 0x12, 0x38, 0x01, 0x75, 0x0e, // length and equality guards
    0x48, 0xff, 0xc1, 0x48, 0xff, 0xc2, 0x49, 0xff, 0xc8, // advance both pointers
    0x80, 0x39, 0, 0x75, 0xe2, // repeat on the next nonzero left byte
    0x0f, 0xb6, 0x12, 0x0f, 0xb6, 0x01, 0x2b, 0xc2, 0xc3,
];

fn repeat_comparison_input(seed: u32) -> Machine {
    let mut machine = seeded_machine(seed);
    let inputs: [&[u8]; 4] = [b"\0\0\0\0\0", b"a\0\0\0\0", b"abc\0\0", b"ab\xffd\0"];
    machine.set_register(Gpr::Rcx, 0x9000);
    machine.set_register(Gpr::Rdx, 0xa000);
    machine.set_register(Gpr::R8, u64::from(seed / 16));
    machine.set_register(Gpr::R9, u64::from(seed % 2));
    machine
        .map_memory(0x9000, inputs[seed as usize % 4].to_vec(), false)
        .unwrap();
    machine
        .map_memory(0xa000, inputs[seed as usize / 4 % 4].to_vec(), false)
        .unwrap();
    machine
}

#[test]
fn backward_loop_keeps_external_header_entries_and_fallthrough() {
    let code = [
        0x33, 0xc0, 0xeb, 5, // entry jumps to the header
        0x83, 0xc0, 11, 0xeb, 0, // earlier continuation also jumps to the header
        0x85, 0xc9, 0x74, 0x16, // header at 9, exits if ECX is zero
        0x83, 0xc0, 3, 0xff, 0xc9, // progress
        0x85, 0xd2, 0x74, 4, 0x85, 0xc9, 0x75, 0xef, // first back edge at 0x18
        0x83, 0xc0, 5, 0x85, 0xc9, 0x75, 0xe8, // second at 0x1f
        0xeb, 0xe1, // fallthrough returns to the earlier continuation
        0x83, 0xc0, 17, 0xc3,
    ];
    let (ir, _) = lift_bytes(&code, &[ENTRY], Vec::new());
    let c = render_c_code(&code);
    assert_eq!(c.dialect, Some(Dialect::C), "{}", c.source);
    assert!(c.source.contains(&format!("L_{:x}:", ENTRY + 9)));
    let evidence = view(&code);
    for jump in [0x2, 0x7] {
        assert_break_at(&evidence, jump);
        assert!(line_at(&c, jump).starts_with(&format!("goto L_{:x};", ENTRY + 9)));
    }
    for (result, condition) in [(evidence, "true"), (c, "1")] {
        assert!(line_at(&result, 0x21).starts_with(&format!("goto L_{:x};", ENTRY + 4)));
        assert!(
            result.source.contains(&format!("while ({condition})")),
            "{}",
            result.source
        );
        for jump in [0x18, 0x1f] {
            assert_continue_at(&result, jump);
        }
        assert_seeded_execution(
            &ir,
            &result,
            |seed| {
                let mut state = seeded_machine(seed);
                state.set_register(Gpr::Rcx, u64::from(seed / 2));
                state.set_register(Gpr::Rdx, u64::from(seed % 2));
                state
            },
            |_| ReplayEnd::Return,
        );
    }
}

#[test]
fn backward_loop_keeps_jumps_into_an_independently_entered_body() {
    let code = [
        0x33, 0xc0, 0x85, 0xc9, 0x74, 0x1d, 0x45, 0x85, 0xc9, 0x75, 0x11, // alternate entry
        0x85, 0xc9, 0x74, 0x14, 0x83, 0xc0, 3, 0xff, 0xc9, // loop header and progress
        0x85, 0xd2, 0x74, 4, 0x85, 0xc9, 0x75, 0xef, // first back edge
        0x83, 0xc0, 5, 0x85, 0xc9, 0x75, 0xe8, // second path and edge
        0x83, 0xc0, 17, 0xc3,
    ];
    let (ir, _) = lift_bytes(&code, &[ENTRY], Vec::new());
    let result = view(&code);
    assert_eq!(result.control_flow.unwrap().gotos, 3, "{}", result.source);
    assert_eq!(result.source.matches("/* multi-entry loop */").count(), 3);
    assert_seeded_execution(
        &ir,
        &result,
        |seed| {
            let mut state = seeded_machine(seed);
            state.set_register(Gpr::Rcx, u64::from(seed / 4));
            state.set_register(Gpr::Rdx, u64::from(seed % 2));
            state.set_register(Gpr::R9, u64::from(seed / 2 % 2));
            state
        },
        |_| ReplayEnd::Return,
    );
}

#[test]
fn nested_early_exit_keeps_the_original_destination_and_latches() {
    let code = [
        0x33, 0xc0, 0x85, 0xc9, 0x74, 0x1c, // empty outer loop
        0x44, 0x8b, 0xd2, 0x45, 0x85, 0xd2, 0x74, 0x0d, // inner count and outer latch
        0x83, 0xc0, 3, 0x41, 0x3b, 0xc0, 0x74, 0x10, // early exit past both loops
        0x41, 0xff, 0xca, 0x75, 0xf3, // inner latch
        0x83, 0xc0, 5, 0xff, 0xc9, 0x75, 0xe4, // outer latch
        0x83, 0xc0, 11, 0xc3, // normal exit
        0x83, 0xc0, 17, 0x83, 0xf0, 31, 0x83, 0xc0, 5, 0x83, 0xf0, 7, 0x83, 0xc0, 13, 0xc3,
    ];
    let (ir, _) = lift_bytes(&code, &[ENTRY], Vec::new());
    let result = view(&code);
    structured(&result);
    assert_transfer_at(&result, 0x14, |kind| {
        matches!(kind, ast::StmtKind::Break { label: Some(_) })
    });
    assert_seeded_execution(
        &ir,
        &result,
        |seed| {
            let mut machine = seeded_machine(seed);
            machine.set_register(Gpr::Rcx, u64::from(seed / 4 % 4));
            machine.set_register(Gpr::Rdx, u64::from(seed % 4));
            machine.set_register(Gpr::R8, [3, 6, 11, 22][seed as usize / 16]);
            machine
        },
        |_| ReplayEnd::Return,
    );
}

#[test]
fn nested_early_exit_keeps_a_transfer_into_the_middle_of_an_arm() {
    let code = [
        0x33, 0xc0, 0x85, 0xc9, 0x74, 0x0f, 0x85, 0xd2, 0x74, 0x25, 0x83, 0xc0, 3, 0x45, 0x85,
        0xc0, 0x74, 0x0f, 0x83, 0xc0, 5, 0x83, 0xc0, 7, 0x45, 0x85, 0xc0, 0x75, 0x12, 0x83, 0xc0,
        11, 0xc3, 0x45, 0x85, 0xc9, 0x74, 5, 0x45, 0x33, 0xc9, 0xeb,
        0xdf, // enter the earlier arm once
        0x83, 0xc0, 13, 0xc3, 0x83, 0xc0, 17, 0xc3,
    ];
    let (ir, _) = lift_bytes(&code, &[ENTRY], Vec::new());
    let result = view(&code);
    assert!(
        line_at(&result, 0x29).starts_with("goto "),
        "{}",
        result.source
    );
    check_conditional_arm_paths(&ir, &result);
}

#[test]
fn local_forward_join_keeps_the_enclosing_loop_test_and_updates() {
    let (ir, _) = lift_bytes(LOCAL_FORWARD_JOIN, &[ENTRY], Vec::new());
    let c = render_c_code(LOCAL_FORWARD_JOIN);
    assert_eq!(c.dialect, Some(Dialect::C), "{}", c.source);
    for result in [view(LOCAL_FORWARD_JOIN), c] {
        for jump in [0x12, 0x17, 0x1c] {
            assert_break_at(&result, jump);
        }
        assert!(line_at(&result, 0x1e).contains("0x7"), "{}", result.source);
        check_shared_tail_paths(&ir, &result);
    }
}

#[test]
fn local_forward_join_preserves_an_enclosing_loop_exit() {
    let mut code = LOCAL_FORWARD_JOIN.to_vec();
    code[5] += 5;
    code[0xe] += 5;
    code[0x13] += 5;
    code[0x24] -= 5;
    code.splice(0x17..0x17, [0x45, 0x85, 0xc9, 0x75, 0x0e]);
    let (ir, _) = lift_bytes(&code, &[ENTRY], Vec::new());
    let evidence = view(&code);
    let c = render_c_code(&code);
    assert_eq!(c.dialect, Some(Dialect::C), "{}", c.source);
    assert!(
        evidence.source.contains("break enclosing_loop_"),
        "{}",
        evidence.source
    );
    assert!(c.source.contains("goto loop_exit_"), "{}", c.source);
    for result in [evidence, c] {
        assert_break_at(&result, 0x12);
        check_local_join_paths(&ir, &result);
    }
}

#[test]
fn local_forward_join_keeps_the_original_continue_target() {
    let mut code = LOCAL_FORWARD_JOIN.to_vec();
    code[5] += 9;
    code[0xe] += 9;
    code[0x13] += 9;
    code[0x24] -= 9;
    code.splice(
        0x17..0x17,
        [0xff, 0xc9, 0x45, 0x85, 0xc9, 0x75, 0xe4, 0xff, 0xc1],
    );
    let (ir, _) = lift_bytes(&code, &[ENTRY], Vec::new());
    let evidence = view(&code);
    let c = render_c_code(&code);
    assert_join_resume(&evidence, &c, "while (");
    for result in [evidence, c] {
        assert_break_at(&result, 0x12);
        check_local_join_paths(&ir, &result);
    }
}

#[test]
fn local_forward_join_resumes_at_the_original_post_test_effects() {
    let code = [
        0x33, 0xc0, 0x85, 0xc9, 0x74, 0x27, // entry guard
        0x85, 0xd2, 0x74, 0x0a, 0x45, 0x85, 0xc0, 0x74, 0x0f, // select an arm
        0x83, 0xc0, 5, 0xeb, 0x0f, // arm jumps to 0x23
        0x83, 0xc0, 11, 0x45, 0x85, 0xc9, 0x75, 0x0a, // continue to 0x26
        0xeb, 0x05, 0x83, 0xc0, 13, 0xeb, 0, // other paths jump to 0x23
        0x83, 0xc0, 7, // shared body tail skipped by continue
        0x83, 0xc0, 3, 0xff, 0xc9, 0x75, 0xd9, // latch effects and test
        0x83, 0xc0, 17, 0xc3,
    ];
    let (ir, _) = lift_bytes(&code, &[ENTRY], Vec::new());
    let evidence = view(&code);
    let c = render_c_code(&code);
    assert_join_resume(&evidence, &c, "} while ((");
    for result in [evidence, c] {
        for jump in [0x12, 0x1c, 0x21] {
            assert_break_at(&result, jump);
        }
        assert_seeded_execution(
            &ir,
            &result,
            |seed| {
                let mut state = seeded_machine(seed);
                state.set_register(Gpr::Rcx, u64::from(seed / 8));
                state.set_register(Gpr::Rdx, u64::from(seed % 2));
                state.set_register(Gpr::R8, u64::from(seed / 2 % 2));
                state.set_register(Gpr::R9, u64::from(seed / 4 % 2));
                state
            },
            |_| ReplayEnd::Return,
        );
    }
}

fn assert_join_resume(evidence: &DecompiledFunction, c: &DecompiledFunction, test: &str) {
    assert_eq!(c.dialect, Some(Dialect::C), "{}", c.source);
    assert!(
        evidence.source.contains("continue enclosing_loop_"),
        "{}",
        evidence.source
    );
    let lines: Vec<_> = c.source.lines().map(str::trim).collect();
    let target = lines
        .iter()
        .find_map(|line| line.strip_prefix("goto loop_resume_"))
        .and_then(|label| label.strip_suffix(';'))
        .unwrap_or_else(|| panic!("{}", c.source));
    let label = format!("loop_resume_{target}: ;");
    assert!(
        lines
            .windows(2)
            .any(|pair| pair[0] == label && pair[1].starts_with(test)),
        "{}",
        c.source
    );
}

#[test]
fn local_forward_join_proves_each_short_circuit_exit() {
    use super::{ImportSlots, Renderer, render_with_imports};
    use crate::ir::{ShortcutReads, SnapshotRead, Width};

    let mut code = LOCAL_FORWARD_JOIN.to_vec();
    code[5] += 12;
    code[0x24] -= 12;
    code.splice(
        6..6,
        [
            0x41, 0x83, 0xf9, 1, 0x74, 0x1e, 0x41, 0x83, 0xf8, 2, 0x74, 0x18,
        ],
    );
    let (mut ir, decoded) = lift_bytes(&code, &[ENTRY], Vec::new());
    let c = render_c_code(&code);
    assert_eq!(c.dialect, Some(Dialect::C), "{}", c.source);
    for result in [view(&code), c] {
        let ast = result.ast.as_ref().unwrap();
        assert!(result.source.contains("||"), "{}", result.source);
        assert!(
            ast.stmts.iter().any(
                |statement| matches!(statement.kind, ast::StmtKind::Break { .. })
                    && statement
                        .origins
                        .first()
                        .is_some_and(|origin| origin.va == ENTRY + 0xa)
            ),
            "{}",
            result.source
        );
        check_local_join_paths(&ir, &result);
    }

    ir.shortcut_reads.push(ShortcutReads {
        jump_va: ENTRY + 0x10,
        reads: vec![SnapshotRead {
            va: 0x9000,
            width: Width::W8,
            bits: 0,
        }],
    });
    let (frame, stack) = crate::ir::frame::recover(&ir, Ok(None), Cancellation::NEVER).unwrap();
    let (result, _) = render_with_imports(
        "func_1000",
        &ir,
        (&frame, &stack),
        &decoded,
        None,
        (&ImportSlots::default(), Some(Renderer::Ast), None),
        Cancellation::NEVER,
    )
    .unwrap();
    assert!(
        result
            .source
            .contains(&format!("goto L_{:x};", ENTRY + 0x2a))
    );
}

fn check_local_join_paths(ir: &Function, result: &DecompiledFunction) {
    assert_seeded_execution(
        ir,
        result,
        |seed| {
            let mut machine = seeded_machine(seed);
            machine.set_register(Gpr::Rcx, u64::from(seed / 32 + 1));
            machine.set_register(Gpr::Rdx, u64::from(seed % 2));
            machine.set_register(Gpr::R8, u64::from(seed / 2 % 4));
            machine.set_register(Gpr::R9, u64::from(seed / 8 % 4));
            machine
        },
        |_| ReplayEnd::Return,
    );
}

#[test]
fn shared_latch_breaks_the_outer_loop_from_a_nested_loop() {
    let (ir, _) = lift_bytes(NESTED_LATCH_EXIT, &[ENTRY], Vec::new());
    let evidence = view(NESTED_LATCH_EXIT);
    let c = render_c_code(NESTED_LATCH_EXIT);
    assert_eq!(c.dialect, Some(Dialect::C), "{}", c.source);
    assert_eq!(
        line_at(&evidence, 0x2c),
        format!("break loop_{:x};", ENTRY + 2)
    );
    let exit = line_at(&c, 0x2c).strip_prefix("goto loop_exit_").unwrap();
    let label = exit.trim_end_matches(';');
    assert!(
        c.source.contains(&format!("loop_exit_{label}: ;")),
        "{}",
        c.source
    );
    for result in [evidence, c] {
        assert_break_at(&result, 0x36);
        assert_exit_at(&result, 0x3b);
        assert_seeded_execution(
            &ir,
            &result,
            |seed| {
                let mut state = seeded_machine(seed);
                state.set_register(Gpr::Rcx, u64::from(seed / 4 + 1));
                state.set_register(Gpr::Rdx, u64::from(seed % 2));
                state.set_register(Gpr::R8, u64::from(seed / 2 % 2));
                state
            },
            |_| ReplayEnd::Return,
        );
    }
}

#[test]
fn shared_latch_keeps_a_nested_exit_with_snapshot_reads() {
    use super::{ImportSlots, Renderer, render_with_imports};
    use crate::ir::{ShortcutReads, SnapshotRead, Width};

    let (mut ir, decoded) = lift_bytes(NESTED_LATCH_EXIT, &[ENTRY], Vec::new());
    ir.shortcut_reads.push(ShortcutReads {
        jump_va: ENTRY + 0x2c,
        reads: vec![SnapshotRead {
            va: 0x9000,
            width: Width::W8,
            bits: 0,
        }],
    });
    let (frame, stack) = crate::ir::frame::recover(&ir, Ok(None), Cancellation::NEVER).unwrap();
    let (result, _) = render_with_imports(
        "func_1000",
        &ir,
        (&frame, &stack),
        &decoded,
        None,
        (&ImportSlots::default(), Some(Renderer::Ast), None),
        Cancellation::NEVER,
    )
    .unwrap();
    assert!(line_at(&result, 0x2c).starts_with(&format!("goto L_{:x};", ENTRY + 0x3f)));
    assert_break_at(&result, 0x36);
}

#[test]
fn shared_latch_keeps_an_alternate_entry_and_shortcut_reads() {
    use super::{ImportSlots, Renderer, render_with_imports};
    use crate::ir::{ShortcutReads, SnapshotRead, Width};

    let mut bypass = vec![0x45, 0x85, 0xc0, 0x75, 0x22]; // another entry at the latch
    bypass.extend(SHARED_LATCH);
    let result = view(&bypass);
    assert!(!result.source.contains("continue;"), "{}", result.source);
    assert!(
        result
            .source
            .contains(&format!("goto L_{:x};", ENTRY + 0x27))
    );
    let (ir, _) = lift_bytes(&bypass, &[ENTRY], Vec::new());
    assert_seeded_execution(
        &ir,
        &result,
        |seed| {
            let mut machine = seeded_machine(seed);
            machine.set_register(Gpr::Rcx, u64::from(seed / 2 % 13 + 1));
            machine.set_register(Gpr::Rdx, u64::from(seed / 3 % 2));
            machine.set_register(Gpr::R8, u64::from(seed % 2));
            machine
        },
        |_| ReplayEnd::Return,
    );

    for jump in [0x16, 0x22] {
        let (mut ir, decoded) = lift_bytes(&SHARED_LATCH, &[ENTRY], Vec::new());
        ir.shortcut_reads.push(ShortcutReads {
            jump_va: ENTRY + jump,
            reads: vec![SnapshotRead {
                va: 0x9000,
                width: Width::W8,
                bits: 0,
            }],
        });
        let (frame, stack) = crate::ir::frame::recover(&ir, Ok(None), Cancellation::NEVER).unwrap();
        let (result, _) = render_with_imports(
            "func_1000",
            &ir,
            (&frame, &stack),
            &decoded,
            None,
            (&ImportSlots::default(), Some(Renderer::Ast), None),
            Cancellation::NEVER,
        )
        .unwrap();
        assert!(
            line_at(&result, jump).starts_with("goto "),
            "{}",
            result.source
        );
    }
}

#[test]
fn nested_while_loops() {
    let result = view(NESTED);
    structured(&result);
    assert!(result.source.contains("\n    while ("));
    assert!(result.source.contains("\n        while ("));
}

#[test]
fn break_inside_loop() {
    let result = view(BREAK_LOOP);
    structured(&result);
    assert!(result.source.contains("while ("));
    assert_eq!(line_at(&result, 8), "break;");
}

#[test]
fn switch_best_effort() {
    let table = fixture_jump_table(0, Gpr::Rax, &[2, 9, 16]);
    let (ir, result) = table_view(INDIRECT, &table);
    assert_aliased_selector_is_unverified(&ir, &result, &table);
    structured(&result);
    assert!(result.source.contains("switch (rax)"));
    assert_eq!(result.source.matches("case ").count(), 3);
    assert_eq!(line_at(&result, 2), "eax = 0x1;");
    assert_eq!(line_at(&result, 9), "eax = 0x2;");
    assert_eq!(line_at(&result, 16), "eax = 0x3;");
}

#[test]
fn switch_cmp_chain_recovers_values() {
    let result = view(&COMPARISON_SWITCH);
    structured(&result);
    for case in ["case 10:", "case 20:", "default:"] {
        assert_eq!(result.source.matches(case).count(), 1);
    }
    assert!(result.source.contains("switch (ecx)"));
    assert_eq!(line_at(&result, 10), "eax = 0x0;");
}

#[test]
fn switch_cmp_chain_needs_two_compares() {
    let result = view(DIAMOND);
    structured(&result);
    assert!(result.source.contains("if ("));
    assert!(!result.source.contains("switch ("));
}

#[test]
fn switch_jump_table_labeled() {
    let mut code = vec![0x48, 0x8b, 0x04, 0xfa]; // mov rax, [rdx+rdi*8]
    code.extend_from_slice(INDIRECT);
    let table = fixture_jump_table(4, Gpr::Rdi, &[6, 13, 20]);
    let (ir, result) = table_view(&code, &table);
    let bytes: Vec<_> = table
        .cases
        .iter()
        .flat_map(|case| case.bytes.iter().copied())
        .collect();
    assert_seeded_execution(
        &ir,
        &result,
        |seed| {
            let mut machine = seeded_machine(seed);
            machine
                .map_memory(table.table_va, bytes.clone(), false)
                .unwrap();
            machine.set_register(Gpr::Rdx, table.table_va);
            machine.set_register(Gpr::Rdi, u64::from(seed % 3));
            machine
        },
        |_| ReplayEnd::Return,
    );
    structured(&result);
    assert_eq!(line_at(&result, 0), "rax = ((uint64_t *)(rdx))[rdi];");
    assert_eq!(line_at(&result, 4), "switch (rdi) {");
    for ordinal in 0..3 {
        assert_eq!(
            result.source.matches(&format!("case {ordinal}:")).count(),
            1
        );
    }
}

#[test]
fn switch_range_plus_table() {
    let (_, result) = table_view(
        &GUARDED_TABLE_DEFAULT_TAKEN,
        &guarded_table(0, 10, 33, [12, 19, 26]),
    );
    structured(&result);
    assert_eq!(result.source.matches("switch (").count(), 1);
    assert_eq!(result.source.matches("default:").count(), 1);
    assert_eq!(result.source.matches("case ").count(), 3);
    assert!(line_at(&result, 4).starts_with("const bool in_range_"));
    assert_eq!(line_at(&result, 33), "eax = 0x9;");
    assert_eq!(result.control_flow.unwrap().unresolved_transfers, 1);
}

const LIVE_TABLE_SETUP: &[u8] = &[
    0x48, 0x83, 0xf9, 2, 0x77, 27, // cmp rcx,2; ja default at 33
    0x4c, 0x8d, 0x1d, 0xf3, 0, 0, 0, // lea r11,[rip+0xf3] (table at 0x100)
    0x41, 0xff, 0x24, 0xcb, // jmp qword ptr [r11+rcx*8]
    0x4c, 0x89, 0xd8, 0xc3, // case 0 reads the setup register
    0xb8, 5, 0, 0, 0, 0xc3, // case 1 at 21
    0xb8, 7, 0, 0, 0, 0xc3, // case 2 at 27
    0xb8, 9, 0, 0, 0, 0xc3, // real default at 33
];

#[test]
fn evidence_closes_a_verified_table_without_eliding_live_setup() {
    let mut table = guarded_table(0, 13, 33, [17, 21, 27]);
    table.outside_loader_slots = true;
    let roots = [ENTRY, ENTRY + 17, ENTRY + 21, ENTRY + 27];
    let (legacy, evidence, _) =
        render_pair_with_tables(LIVE_TABLE_SETUP, &roots, vec![table.clone()]);
    assert_eq!(legacy.control_flow.unwrap().unresolved_transfers, 1);
    assert_eq!(evidence.control_flow.unwrap().unresolved_transfers, 0);
    assert_eq!(
        evidence.ast.as_ref().unwrap().metrics.unresolved_transfers,
        0
    );
    assert!(evidence.source.contains("r11 ="), "{}", evidence.source);
    assert_eq!(evidence.source.matches("default:").count(), 1);
    let (ir, _) = lift_bytes(LIVE_TABLE_SETUP, &roots, vec![table.clone()]);
    let bytes: Vec<_> = table
        .cases
        .iter()
        .flat_map(|case| case.bytes.iter().copied())
        .collect();
    let setup = |selector, bytes| {
        let mut machine = seeded_machine(selector);
        machine.set_register(Gpr::Rcx, u64::from(selector));
        machine.map_memory(table.table_va, bytes, false).unwrap();
        machine
    };
    assert_seeded_execution(
        &ir,
        &evidence,
        |seed| setup(seed % 5, bytes.clone()),
        |_| ReplayEnd::Return,
    );
    let mut corrupted = bytes;
    corrupted[..8].copy_from_slice(&table.cases[1].target_va.to_le_bytes());
    assert_seeded_execution(
        &ir,
        &evidence,
        |_| setup(0, corrupted.clone()),
        |_| {
            ReplayEnd::Fault(EvalError::UnverifiedSwitchTarget {
                source_va: table.dispatch_va,
                target_va: table.cases[1].target_va,
            })
        },
    );
}

#[test]
fn evidence_shares_a_tail_after_both_dispatch_defaults_are_proved() {
    use crate::switches::Encoding;

    let code = [
        0x85, 0xd2, 0x75, 0x17, // select the first or second dispatch
        0x48, 0x83, 0xf9, 2, 0x77, 0x28, // first guard
        0x4c, 0x8d, 0x1d, 0x4b, 0, 0, 0, // table at 0x5c
        0x4d, 0x63, 0x14, 0x8b, 0x4d, 0x03, 0xd3, 0x41, 0xff, 0xe2, 0x48, 0x83, 0xf9, 2, 0x77,
        0x11, // second guard
        0x4c, 0x8d, 0x1d, 0x40, 0, 0, 0, // table at 0x68
        0x4d, 0x63, 0x14, 0x8b, 0x4d, 0x03, 0xd3, 0x41, 0xff, 0xe2, 0xb8, 9, 0, 0, 0, 0xeb,
        0x13, // default at 0x32
        0xb8, 5, 0, 0, 0, 0xeb, 0x0c, // shared case at 0x39
        0xb8, 7, 0, 0, 0, 0xeb, 0x05, // shared case at 0x40
        0xb8, 11, 0, 0, 0, // shared case at 0x47
        0x83, 0xc0, 1, 0x83, 0xc0, 2, 0x83, 0xc0, 3, // common tail at 0x4c
        0x83, 0xc0, 4, 0x83, 0xc0, 5, 0xc3,
    ];
    let table = |compare, dispatch, rows, targets: [u64; 3]| {
        let mut table = guarded_table(
            compare,
            dispatch - compare,
            0x32 - compare,
            targets.map(|target| target - compare),
        );
        table.table_va = ENTRY + rows;
        table.encoding = Encoding::RelativeI32 {
            base_va: table.table_va,
        };
        table.outside_loader_slots = true;
        for (i, (case, target)) in table.cases.iter_mut().zip(targets).enumerate() {
            let offset = rows + 4 * i as u64;
            case.entry_va = ENTRY + offset;
            case.entry_rva = 0x1000 + offset as u32;
            case.file_offset = offset as usize;
            case.bytes = (target as i32 - rows as i32).to_le_bytes().to_vec();
        }
        table
    };
    let tables = vec![
        table(4, 0x18, 0x5c, [0x39, 0x40, 0x47]),
        table(0x1b, 0x2f, 0x68, [0x47, 0x39, 0x40]),
    ];
    let roots = [ENTRY, ENTRY + 0x39, ENTRY + 0x40, ENTRY + 0x47];
    let (ir, _) = lift_bytes(&code, &roots, tables.clone());
    let (_, evidence, _) = render_pair_with_tables(&code, &roots, tables.clone());
    let flow = evidence.control_flow.unwrap();
    assert_eq!(flow.unresolved_transfers, 0);
    assert!(flow.gotos < 12, "{}", evidence.source);
    for offset in [0x37, 0x3e, 0x45] {
        assert_eq!(line_at(&evidence, offset), "break;", "{}", evidence.source);
    }
    let setup = |seed| {
        let mut machine = seeded_machine(seed);
        machine.set_register(Gpr::Rcx, u64::from(seed / 2 % 5));
        machine.set_register(Gpr::Rdx, u64::from(seed % 2));
        for table in &tables {
            let bytes = table
                .cases
                .iter()
                .flat_map(|case| case.bytes.iter().copied())
                .collect();
            machine.map_memory(table.table_va, bytes, false).unwrap();
        }
        machine
    };
    assert_seeded_execution(&ir, &evidence, setup, |_| ReplayEnd::Return);

    let mut unproved = tables;
    unproved[1].default_va = None;
    let (_, fallback, _) = render_pair_with_tables(&code, &roots, unproved);
    assert_eq!(fallback.control_flow.unwrap().unresolved_transfers, 1);
    for offset in [0x37, 0x3e, 0x45] {
        assert!(
            line_at(&fallback, offset).starts_with("goto "),
            "{}",
            fallback.source
        );
    }
}

#[test]
fn evidence_keeps_the_table_fallback_when_setup_has_an_independent_entry() {
    let mut code = vec![0x45, 0x85, 0xc0, 0x75, 6]; // branch straight to setup
    code.extend(LIVE_TABLE_SETUP);
    code[14] = 0xee; // compensate for the longer prefix in the table address
    let mut table = guarded_table(5, 13, 33, [17, 21, 27]);
    table.outside_loader_slots = true;
    let (_, evidence) = table_view(&code, &table);
    assert_eq!(evidence.control_flow.unwrap().unresolved_transfers, 1);
    assert!(evidence.source.contains("unresolved_switch_index();"));
}

#[test]
fn guarded_table_with_shared_default_keeps_the_dispatch_and_branch_paths() {
    let mut code = LIVE_TABLE_SETUP[..17].to_vec();
    code[5] = 26; // ja default at 32
    code.extend_from_slice(&[
        0x45, 0x84, 0xc0, 0x74, 10, // case 0: test r8b,r8b; je default
        0x4c, 0x89, 0xd8, 0xc3, // the non-default path reads r11
        0xb8, 5, 0, 0, 0, 0xc3, // case 2 at 26
        0xb8, 9, 0, 0, 0, 0xc3, // default, also case 1, at 32
    ]);
    let mut table = guarded_table(0, 13, 32, [17, 32, 26]);
    table.outside_loader_slots = true;
    let roots = [ENTRY, ENTRY + 17, ENTRY + 26, ENTRY + 32];
    let (ir, _) = lift_bytes(&code, &roots, vec![table.clone()]);
    let (_, view, _) = render_pair_with_tables(&code, &roots, vec![table.clone()]);
    structured(&view);
    assert_eq!(view.control_flow.as_ref().unwrap().unresolved_transfers, 0);
    assert_eq!(view.source.matches("default:").count(), 1);
    assert_eq!(view.source.matches("eax = 0x9;").count(), 1);
    assert_eq!(line_at(&view, 20), "if (r8b == 0) {");

    let bytes: Vec<_> = table
        .cases
        .iter()
        .flat_map(|case| case.bytes.iter().copied())
        .collect();
    let setup = |seed, bytes: &[u8]| {
        let mut machine = seeded_machine(seed);
        let selector = seed / 2 % 4;
        machine.set_register(Gpr::Rcx, u64::from(selector));
        machine.set_register(Gpr::R8, u64::from(seed % 2));
        if selector < 3 {
            machine
                .map_memory(table.table_va, bytes.to_vec(), false)
                .unwrap();
        }
        machine
    };
    assert_seeded_execution(
        &ir,
        &view,
        |seed| setup(seed, &bytes),
        |_| ReplayEnd::Return,
    );

    let mut corrupted = bytes.clone();
    corrupted[8..16].copy_from_slice(&table.cases[2].target_va.to_le_bytes());
    assert_seeded_execution(
        &ir,
        &view,
        |_| setup(2, &corrupted),
        |_| {
            ReplayEnd::Fault(EvalError::UnverifiedSwitchTarget {
                source_va: table.dispatch_va,
                target_va: table.cases[2].target_va,
            })
        },
    );
}

#[test]
fn evidence_groups_nonadjacent_table_aliases_without_an_extra_step() {
    let mut code = LIVE_TABLE_SETUP.to_vec();
    // The default is before the other case, so it cannot become a
    // post-switch continuation.
    code[5] = 11;
    code[17..21].copy_from_slice(&[0x31, 0xc0, 0x90, 0xc3]); // xor eax,eax; nop; ret
    let mut table = guarded_table(0, 13, 17, [21, 17, 21]);
    table.outside_loader_slots = true;
    let roots = [ENTRY, ENTRY + 17, ENTRY + 21];
    let (_, evidence, _) = render_pair_with_tables(&code, &roots, vec![table.clone()]);
    assert_eq!(evidence.control_flow.unwrap().unresolved_transfers, 0);
    assert_eq!(evidence.source.matches("case ").count(), 3);
    assert_eq!(evidence.source.matches("default:").count(), 0);
    let ast = evidence.ast.as_ref().unwrap();
    let cases = ast
        .stmts
        .iter()
        .find_map(|statement| match &statement.kind {
            ast::StmtKind::Switch {
                cases, guard: None, ..
            } if cases.iter().map(|case| case.first).eq([0, 2, 1]) => Some(cases),
            _ => None,
        })
        .expect("the shared target groups nonadjacent labels");
    let alias = cases[0].body.0 as usize;
    let branch = cases[1].body.0 as usize;
    assert!(matches!(&ast.stmts[alias].kind, ast::StmtKind::Block(items) if items.is_empty()));
    assert!(matches!(&ast.stmts[branch].kind, ast::StmtKind::Block(items) if !items.is_empty()));
    assert!(matches!(
        ast.stmts[cases[2].body.0 as usize].kind,
        ast::StmtKind::Goto { .. }
    ));
    assert_eq!(ast.stmts[alias].origins, ast.stmts[branch].origins);

    let table_va = table.table_va;
    let bytes: Vec<_> = table
        .cases
        .iter()
        .flat_map(|case| case.bytes.iter().copied())
        .collect();
    let setup = |i| {
        let mut machine = seeded_machine(i);
        machine.set_register(Gpr::Rcx, u64::from(i));
        machine.map_memory(table_va, bytes.clone(), false).unwrap();
        machine
    };
    let (ir, _) = lift_bytes(&code, &roots, vec![table]);
    assert_seeded_execution(
        &ir,
        &evidence,
        |seed| setup(seed % 5),
        |_| ReplayEnd::Return,
    );
    let direct = eval::run(ast, setup(2), 128, Cancellation::NEVER).unwrap();
    let aliased = eval::run(ast, setup(0), direct.steps, Cancellation::NEVER).unwrap();
    assert_eq!(aliased.steps, direct.steps);
    assert_eq!(aliased.return_value, direct.return_value);
    let limit = direct.steps;
    let mut ordinary_fallthrough = ast.clone();
    ordinary_fallthrough.stmts[alias].origins.clear();
    assert!(matches!(
        eval::run(&ordinary_fallthrough, setup(0), limit, Cancellation::NEVER),
        Err(eval::Error::StepBudget(steps)) if steps == limit
    ));
}

#[test]
fn evidence_keeps_a_table_case_with_a_separate_native_entry() {
    let code = [
        0x85, 0xd2, 0x75, 0x14, // entry to case zero outside the table
        0x48, 0x83, 0xf9, 2, 0x77, 0x0b, // range guard
        0x4c, 0x8d, 0x1d, 0xef, 0, 0, 0, 0x41, 0xff, 0x24, 0xcb, // table dispatch
        0x33, 0xc0, 0xc3, 0xb8, 5, 0, 0, 0, 0xc3, // default and aliased body
    ];
    let mut table = guarded_table(4, 13, 17, [20, 17, 20]);
    let (ir, result) = verified_case_view(&code, &mut table);
    let target = format!("goto L_{:x};", ENTRY + 24);
    assert!(result.source.contains(&target), "{}", result.source);
    assert_seeded_execution(
        &ir,
        &result,
        |seed| table_case_machine(&table, seed, seed / 2 % 5, seed % 2),
        |_| ReplayEnd::Return,
    );
}

#[test]
fn evidence_moves_terminal_table_cases_into_a_loop_switch() {
    let code = [
        0x33, 0xc0, 0x83, 0xf9, 0, 0x74, 0x25, // initialize and optionally skip the loop
        0x48, 0x83, 0xfa, 2, 0x77, 0x1f, // select a case or leave the loop
        0x4c, 0x8d, 0x1d, 0xec, 0, 0, 0, 0x41, 0xff, 0x24, 0xd3, // dispatch
        0x83, 0xc0, 7, 0xff, 0xc9, 0x75, 0xe8, 0xc3, // repeat or return
        0x83, 0xc0, 13, 0xeb, 7, // leave the loop from the middle case
        0x83, 0xc0, 5, 0xff, 0xc9, 0x75, 0xdb, // repeat or leave
        0x83, 0xc0, 3, 0xc3,
    ];
    let mut table = guarded_table(7, 13, 37, [17, 25, 30]);
    table.selector.parent = Gpr::Rdx;
    let (ir, result) = verified_case_view(&code, &mut table);
    structured(&result);
    assert!(
        result.source.contains("break enclosing_loop_"),
        "{}",
        result.source
    );
    assert_seeded_execution(
        &ir,
        &result,
        |seed| table_case_machine(&table, seed, seed / 4 % 8, seed % 4),
        |_| ReplayEnd::Return,
    );
}

fn verified_case_view(code: &[u8], table: &mut JumpTable) -> (Function, DecompiledFunction) {
    table.outside_loader_slots = true;
    let roots: Vec<_> = std::iter::once(ENTRY)
        .chain(table.cases.iter().map(|case| case.target_va))
        .collect();
    let (ir, _) = lift_bytes(code, &roots, vec![table.clone()]);
    let (legacy, evidence, _) = render_pair_with_tables(code, &roots, vec![table.clone()]);
    assert_eq!(legacy.control_flow.unwrap().unresolved_transfers, 1);
    assert_eq!(evidence.control_flow.unwrap().unresolved_transfers, 0);
    (ir, evidence)
}

fn table_case_machine(table: &JumpTable, seed: u32, rcx: u32, rdx: u32) -> Machine {
    let mut machine = seeded_machine(seed);
    machine.set_register(Gpr::Rcx, u64::from(rcx));
    machine.set_register(Gpr::Rdx, u64::from(rdx));
    let bytes = table
        .cases
        .iter()
        .flat_map(|entry| entry.bytes.iter().copied())
        .collect();
    machine.map_memory(table.table_va, bytes, false).unwrap();
    machine
}

#[test]
fn switch_bail_no_crash() {
    // Match the two successors supplied by the Python graph fixture.
    let table = fixture_jump_table(0, Gpr::Rax, &[2, 9]);
    let (ir, mapped) = table_view(INDIRECT, &table);
    assert_aliased_selector_is_unverified(&ir, &mapped, &table);
    structured(&mapped);
    assert_eq!(mapped.source.matches("case ").count(), 2);
    assert!(mapped.source.contains("case 0:"));
    assert!(mapped.source.contains("case 1:"));
    assert!(mapped.source.contains("unresolved_switch_index();"));
    assert_eq!(mapped.control_flow.unwrap().unresolved_transfers, 1);

    // Without a case-to-target mapping, the same byte roots give the
    // native renderer an unresolved dispatch and two separate blocks.
    let roots = [ENTRY, ENTRY + 2, ENTRY + 9];
    let (legacy, evidence, _) = render_pair_with_tables(INDIRECT, &roots, Vec::new());
    let result = check_flow(legacy, evidence);
    let (ir, _) = lift_bytes(INDIRECT, &roots, Vec::new());
    assert_seeded_execution(&ir, &result, seeded_machine, |_| ReplayEnd::Unavailable {
        ir: EvalError::Unsupported(ENTRY),
        at: ENTRY,
    });
    assert!(!result.source.contains("switch ("));
    assert!(line_at(&result, 0).starts_with("unresolved_jump(rax)"));
    assert_eq!(result.control_flow.unwrap().unresolved_transfers, 1);
    assert_eq!(line_at(&result, 2), "eax = 0x1;");
    assert_eq!(line_at(&result, 9), "eax = 0x2;");
}

#[test]
fn labeled_break_to_outer() {
    let result = view(&OUTER_BREAK);
    structured(&result);
    assert_eq!(result.ast.as_ref().unwrap().metrics.labels, 1);
    assert_eq!(line_at(&result, 13), "break loop_140001000;");
    assert!(result.source.contains("loop_140001000:\n    while ("));
    assert!(result.source.contains("\n        while ("));
}

#[test]
fn labeled_continue_to_outer() {
    let mut code = OUTER_BREAK;
    code[14] = 0xf1; // Multi-level continue from 13 to outer header at 0.
    let result = view(&code);
    structured(&result);
    assert_eq!(result.ast.as_ref().unwrap().metrics.labels, 1);
    assert_eq!(line_at(&result, 13), "continue loop_140001000;");
    assert!(result.source.contains("loop_140001000:\n    while ("));
}

#[test]
fn no_labels_when_unnecessary() {
    let result = view(BREAK_LOOP);
    structured(&result);
    assert_eq!(result.ast.as_ref().unwrap().metrics.labels, 0);
    assert_eq!(line_at(&result, 8), "break;");
}

const TWO_BLOCK_POST_TEST: [u8; 17] = [
    0x31, 0xc0, // xor eax, eax
    0x85, 0xc9, 0x74, 10, // guard at 2 exits to 16
    0x39, 0xd0, 0x74, 6, // header at 6 exits to 16 if EAX == EDX
    0xff, 0xc0, 0xff, 0xc9, 0x75, 0xf6, // latch at 10 increments EAX, decrements ECX
    0xc3,
];

#[test]
fn two_block_post_test_loop_preserves_the_two_exit_paths() {
    let mut split_exit = TWO_BLOCK_POST_TEST[..16].to_vec();
    split_exit[9] = 9; // Early hit skips the ADD at 16 and returns at 19.
    split_exit.extend([0x83, 0xc0, 0x10, 0xc3]);
    let inputs = [(0, 0), (4, 0), (1, 7), (4, 3), (5, 7)];
    let state = |seed| {
        let (count, stop) = inputs[seed as usize % inputs.len()];
        let mut machine = seeded_machine(seed);
        machine.set_register(Gpr::Rcx, count);
        machine.set_register(Gpr::Rdx, stop);
        machine
    };
    for (code, gotos) in [
        (TWO_BLOCK_POST_TEST.as_slice(), 0),
        (split_exit.as_slice(), 1),
    ] {
        let (ir, _) = lift_bytes(code, &[ENTRY], Vec::new());
        let evidence = view(code);
        let rendered_c = render_c_code(code);
        assert_eq!(
            rendered_c.dialect,
            Some(Dialect::C),
            "{}",
            rendered_c.source
        );
        for result in [&evidence, &rendered_c] {
            assert!(
                result.control_flow.unwrap().gotos <= gotos,
                "{}",
                result.source
            );
            assert!(result.source.contains("do {"), "{}", result.source);
            if gotos == 1 {
                assert_exit_at(result, 8);
            }
            assert_seeded_execution(&ir, result, state, |_| ReplayEnd::Return);
        }
    }
}

#[test]
fn two_block_post_test_preserves_c_progress_and_an_extra_latch_entry() {
    let mut spin = TWO_BLOCK_POST_TEST;
    spin[10..14].copy_from_slice(&[0x90, 0x90, 0x85, 0xc9]); // No register changes in the latch.
    let rendered = render_c_code(&spin);
    assert_eq!(rendered.dialect, Some(Dialect::C), "{}", rendered.source);
    assert!(
        rendered.source.contains("(volatile unsigned char){0}, 1"),
        "{}",
        rendered.source
    );
    let (ir, _) = lift_bytes(&spin, &[ENTRY], Vec::new());
    let input = || {
        let mut machine = seeded_machine(0);
        machine.set_register(Gpr::Rcx, 1);
        machine.set_register(Gpr::Rdx, 1);
        machine
    };
    assert!(matches!(
        input().run(&ir, 256),
        Err(EvalError::StepBudget(_))
    ));
    assert!(matches!(
        eval::run(&rendered.ast.unwrap(), input(), 256, Cancellation::NEVER),
        Err(eval::Error::StepBudget(256))
    ));

    let mut bypass = vec![0x45, 0x85, 0xc0, 0x75, 10]; // One new entry straight into the latch.
    bypass.extend(TWO_BLOCK_POST_TEST);
    let result = view(&bypass);
    // A one-iteration exit scope leaves the actual multi-entry cycle flat.
    assert_eq!(
        result.source.matches("do {").count(),
        1,
        "{}",
        result.source
    );
    assert!(
        result.source.contains("} while (!(true));"),
        "{}",
        result.source
    );
    for target in [11, 15] {
        assert!(
            result.source.contains(&format!(
                "goto L_{:x}; /* multi-entry loop */",
                ENTRY + target
            )),
            "{}",
            result.source
        );
    }
    let (ir, _) = lift_bytes(&bypass, &[ENTRY], Vec::new());
    assert_seeded_execution(
        &ir,
        &result,
        |seed| {
            let mut machine = seeded_machine(seed);
            machine.set_register(Gpr::Rcx, u64::from(seed / 2 % 9 + 1));
            machine.set_register(Gpr::Rdx, u64::from(seed / 3 % 7));
            machine.set_register(Gpr::R8, u64::from(seed % 2));
            machine
        },
        |_| ReplayEnd::Return,
    );
}

const POST_TEST_WITH_EXIT_ARMS: &[u8] = &[
    0x31, 0xc0, // xor eax, eax
    0x80, 0x39, 0, 0x75, 33, // probe at 2, early exit to 40
    0x80, 0x79, 1, 0, 0x75, 19, // probe at 7, exit arm at 32
    0x80, 0x79, 2, 0, 0x75, 18, // probe at 13, exit arm at 37
    0x48, 0x83, 0xc1, 3, 0xff, 0xc0, // advance by three and count a full group
    0x83, 0xea, 1, 0x75, 0xe4, // decrement EDX, repeat at 2
    0xeb, 8, // latch exit to 40
    0x83, 0xc0, 7, 0xeb, 3, // first private arm, jumps to 40
    0x83, 0xc0, 9, // second private arm, falls through to 40
    0xc3,
];

#[test]
fn post_test_exit_arms_preserve_path_effects_and_conditional_reads() {
    const DATA: u64 = 0x6200_0000;
    let setup = |seed: u32| {
        let mut data = vec![0; 6];
        if let Some(byte) = data.get_mut(seed as usize % 7) {
            *byte = 1;
        }
        let mut machine = seeded_machine(seed);
        machine.map_memory(DATA, data, false).unwrap();
        machine.set_register(Gpr::Rcx, DATA);
        machine.set_register(Gpr::Rdx, 2);
        machine.watch_memory_reads(DATA + 5)
    };
    let (ir, _) = lift_bytes(POST_TEST_WITH_EXIT_ARMS, &[ENTRY], Vec::new());
    let result = view(POST_TEST_WITH_EXIT_ARMS);
    structured(&result);
    assert!(result.source.contains("do {"), "{}", result.source);
    assert_seeded_execution(&ir, &result, setup, |_| ReplayEnd::Return);
    let ast = result.ast.as_ref().unwrap();
    for (seed, expected) in [0, 7, 9, 1, 8, 10, 2].into_iter().enumerate() {
        let before = setup(seed as u32);
        let native = setup(seed as u32).run(&ir, 256).unwrap();
        let actual = eval::run(ast, before, 256, Cancellation::NEVER).unwrap();
        let reads = u32::from(seed >= 5);
        assert_eq!(native.machine.watched_memory_read_count(), reads);
        assert_eq!(actual.machine.watched_memory_read_count(), reads);
        assert_eq!(actual.return_value, Some(expected));
    }
}

#[test]
fn post_test_exit_arm_preserves_an_alternate_entry() {
    const DATA: u64 = 0x6200_0000;
    let mut alternate = vec![0x45, 0x85, 0xc0, 0x75, 32]; // Alternate entry to the arm.
    alternate.extend_from_slice(POST_TEST_WITH_EXIT_ARMS);
    let (ir, _) = lift_bytes(&alternate, &[ENTRY], Vec::new());
    let result = view(&alternate);
    let setup = |seed| {
        let mut data = vec![0; 6];
        if let Some(byte) = data.get_mut((seed / 2) as usize % 7) {
            *byte = 1;
        }
        let mut machine = seeded_machine(seed);
        machine.map_memory(DATA, data, false).unwrap();
        machine.set_register(Gpr::Rcx, DATA);
        machine.set_register(Gpr::Rdx, 2);
        machine.set_register(Gpr::R8, u64::from(seed % 2));
        machine.watch_memory_reads(DATA)
    };
    assert_seeded_execution(&ir, &result, setup, |_| ReplayEnd::Return);
    let ast = result.ast.as_ref().unwrap();
    for seed in 0..14 {
        let execution = eval::run(ast, setup(seed), 256, Cancellation::NEVER).unwrap();
        assert_eq!(
            execution.machine.watched_memory_read_count(),
            u32::from(seed % 2 == 0)
        );
    }
}

#[test]
fn irreducible_two_entry_loop_keeps_the_second_entry_goto() {
    let (ir, cfg) = graph(IRREDUCIBLE);
    let analysis = cfg
        .graph
        .analyze(&mut Budget::new(Cancellation::NEVER))
        .unwrap();
    assert!(analysis.loops.natural.is_empty());
    let [region] = analysis.loops.irreducible.as_slice() else {
        panic!("expected a two-entry cycle");
    };
    assert_eq!(
        region
            .entries
            .iter()
            .map(|&block| start(&ir, &cfg, block))
            .collect::<Vec<_>>(),
        [4, 8]
    );
    let result = view(IRREDUCIBLE);
    assert_eq!(result.control_flow.unwrap().gotos, 1, "{}", result.source);
    assert!(result.source.contains("do {"));
    assert!(
        result
            .source
            .contains(&format!("goto L_{:x}; /* multi-entry loop */", ENTRY + 8))
    );
}

#[test]
fn irreducible_loop_refuses_an_extra_entry_or_exit() {
    let extra_entry = [&[0x85, 0xf6, 0x74, 8][..], IRREDUCIBLE].concat();
    let mut extra_exit = IRREDUCIBLE.to_vec();
    extra_exit[7] = 5;
    extra_exit.push(0xc3);
    for code in [extra_entry, extra_exit] {
        let result = view(&code);
        assert!(!result.source.contains("do {"), "{}", result.source);
        assert!(result.source.contains("/* multi-entry loop */"));
    }
}

#[test]
fn multi_entry_loop_preserves_returning_and_nonterminating_paths() {
    let code = [
        0x31, 0xc0, // xor eax, eax
        0x85, 0xc9, 0x75, 4, // dispatch to A or B
        0x85, 0xd2, 0x74, 7, // A exits when EDX is zero
        0xff, 0xc0, 0x45, 0x85, 0xc0, 0x75,
        0xf5, // B increments EAX and loops when R8D is nonzero
        0xc3,
    ];
    let (ir, _) = lift_bytes(&code, &[ENTRY], Vec::new());
    let result = render_c_code(&code);
    assert_eq!(result.dialect, Some(Dialect::C), "{}", result.source);
    assert!(
        result.source.contains("(volatile unsigned char){0}, 1"),
        "{}",
        result.source
    );
    let ast = result.ast.unwrap();
    for selector in [0, 1] {
        for (a, b) in [(0, 1), (1, 0), (1, 1)] {
            let input = || {
                let mut machine = seeded_machine(0);
                machine.set_register(Gpr::Rcx, selector);
                machine.set_register(Gpr::Rdx, a);
                machine.set_register(Gpr::R8, b);
                machine
            };
            let reference = input().run(&ir, 256);
            let actual = eval::run(&ast, input(), 256, Cancellation::NEVER);
            if a == 1 && b == 1 {
                assert!(matches!(reference, Err(EvalError::StepBudget(_))));
                assert!(matches!(actual, Err(eval::Error::StepBudget(256))));
            } else {
                let reference = reference.unwrap();
                let actual = actual.unwrap();
                assert_eq!(
                    actual.return_value,
                    Some(reference.machine.register(Gpr::Rax))
                );
                assert_eq!(actual.branches, reference.branches);
                assert_eq!(actual.machine.flags, reference.machine.flags);
            }
        }
    }
}

#[test]
fn structure_empty_function() {
    let result = view(&[]);
    structured(&result);
    let ast = result.ast.unwrap();
    let (ir, _) = lift_bytes(&[], &[ENTRY], Vec::new());
    for seed in 0..64 {
        assert!(matches!(
            seeded_machine(seed).run(&ir, 64),
            Err(EvalError::MissingInstruction(ENTRY))
        ));
        assert!(matches!(
            eval::run(&ast, seeded_machine(seed), 64, Cancellation::NEVER),
            Err(eval::Error::MissingReturn)
        ));
    }
    assert!(
        matches!(&ast.stmts[ast.body.0 as usize].kind, ast::StmtKind::Block(items) if items.is_empty())
    );
    assert_eq!(ast.metrics.budget_stops, 0);
    assert!(result.source_locations.is_empty());
}

#[test]
fn end_to_end_if_else_structures() {
    let mut code = DIAMOND.to_vec();
    code[1] = 0xff; // cmp edi, 1, the register in the Python lift smoke.
    let result = view(&code);
    structured(&result);
    assert!(line_at(&result, 3).contains("edi"));
    assert_eq!(result.source.matches("} else {").count(), 1);
    assert_eq!(line_at(&result, 5), "eax = 0x2;");
    assert_eq!(line_at(&result, 12), "eax = 0x3;");
}
