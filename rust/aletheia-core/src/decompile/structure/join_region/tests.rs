use super::*;
use crate::decompile::ast::{
    self, Expr, ExprKind, Label, NativeIntrinsic, Origin, Role, Signature,
};
use crate::decompile::{eval, structure::clean_labels};
use crate::disasm;
use crate::ir::evaluate::Machine;
use crate::ir::{self, Function, Gpr, Operation};

const ENTRY: u64 = 0x1000;
const LABELS: [u64; 3] = [0x1009, 0x1013, 0x101d];

fn lift_fixture(code: &[u8]) -> Function {
    let decoded = disasm::disassemble_regions_bounded(
        &[disasm::CodeRegion {
            base: ENTRY,
            bytes: code,
        }],
        &[ENTRY],
        64,
        disasm::DisassemblyLimits {
            max_instructions: 32,
            follow_calls: false,
            ..Default::default()
        },
    );
    assert!(decoded.diagnostics.complete);
    ir::lift_function(
        None,
        ENTRY,
        &decoded.instructions,
        Vec::new(),
        Cancellation::NEVER,
    )
    .unwrap()
}

fn fixture_ast(ir: &Function, labels: &[u64], block_starts: &[u64]) -> FunctionAst {
    let mut ast = FunctionAst {
        schema_version: ast::AST_SCHEMA_VERSION,
        ir_schema_version: ir.schema_version,
        entry_va: ir.entry_va,
        signature: Signature {
            name: "shared_join".into(),
            result: None,
            unresolved_result: false,
            integer_result: None,
            scalar_result: None,
            parameters: Vec::new(),
        },
        variables: Vec::new(),
        register_flow: None,
        stmts: Vec::new(),
        exprs: Vec::new(),
        labels: labels
            .iter()
            .map(|&va| Label {
                name: format!("L_{va:x}"),
                va: Some(va),
            })
            .collect(),
        body: StmtId(0),
        elided: Vec::new(),
        metrics: Default::default(),
        passes: Vec::new(),
        diagnostics: Vec::new(),
    };
    let label = |va| LabelId(labels.iter().position(|&entry| entry == va).unwrap() as u32);
    let mut block = Vec::new();
    let mut roots = Vec::new();
    for instruction in &ir.instructions {
        let source = instruction.source;
        let va = source.va;
        if block_starts.contains(&va) {
            roots.push(stmt(
                &mut ast,
                StmtKind::Block(std::mem::take(&mut block)),
                Vec::new(),
            ));
        }
        if labels.contains(&va) {
            block.push(stmt(&mut ast, StmtKind::Label(label(va)), Vec::new()));
        }
        let controls = Origin {
            va,
            role: Role::Controls,
        };
        let jump = |target| StmtKind::Goto {
            label: label(target),
            reason: FallbackReason::FlatRendering,
        };
        let kind = match instruction.operation {
            Operation::Return { stack_adjust } => {
                let ret = stmt(&mut ast, StmtKind::Return(None), vec![controls]);
                ast.stmts[ret.0 as usize].native_stack_adjust = Some(stack_adjust);
                block.push(ret);
                continue;
            }
            Operation::Branch {
                condition,
                target_va,
                fallthrough_va,
            } => {
                let then = stmt(&mut ast, jump(target_va), vec![controls]);
                let cond = expression(
                    &mut ast,
                    controls,
                    NativeIntrinsic::Branch {
                        condition,
                        target_va,
                        fallthrough_va,
                        predicate: None,
                    },
                );
                StmtKind::If {
                    cond,
                    then,
                    otherwise: None,
                }
            }
            Operation::Jump {
                target: ir::Target::Direct { va },
            } if labels.contains(&va) => jump(va),
            Operation::Jump {
                target: ir::Target::Direct { va },
            } => {
                assert!(!ir.instructions.iter().any(|row| row.source.va == va));
                StmtKind::TailTransfer { target_va: va }
            }
            ref operation => StmtKind::Eval(expression(
                &mut ast,
                Origin {
                    va,
                    role: Role::Evidence,
                },
                NativeIntrinsic::IntegerEffect {
                    source,
                    operation: Box::new(operation.clone()),
                },
            )),
        };
        block.push(stmt(&mut ast, kind, vec![controls]));
    }
    roots.push(stmt(&mut ast, StmtKind::Block(block), Vec::new()));
    ast.body = stmt(&mut ast, StmtKind::Block(roots), Vec::new());
    clean_labels(&mut ast, Cancellation::NEVER).unwrap();
    ast
}

fn group_siblings(ast: &mut FunctionAst, range: Range<usize>) {
    let StmtKind::Block(roots) = &mut ast.stmts[ast.body.0 as usize].kind else {
        unreachable!();
    };
    let start = range.start;
    let inner = roots.drain(range).collect();
    let block = stmt(ast, StmtKind::Block(inner), Vec::new());
    let StmtKind::Block(roots) = &mut ast.stmts[ast.body.0 as usize].kind else {
        unreachable!();
    };
    roots.insert(start, block);
}

#[test]
fn terminal_arms_inline_proved_entries_and_keep_native_fallthrough() {
    let mut code = [
        0x31, 0xc0, 0x83, 0xf9, 1, 0x74, 7, // selector 1 branches to 0x100e
        0x83, 0xf9, 2, 0x74, 6, 0xeb, 8, // selector 2 branches to 0x1012, default to 0x1016
        0x83, 0xc0, 1, 0xc3, // first arm
        0x83, 0xc0, 2, 0xc3, // second arm
        0x83, 0xc0, 4, 0xc3, // default arm
    ];
    for fallthrough in [false, true] {
        if fallthrough {
            code[0x11] = 0x90; // first arm also reaches the second through a native fallthrough
        }
        let ir = lift_fixture(&code);
        let layout = Layout::new(&ir, Cancellation::NEVER).unwrap();
        let before = fixture_ast(&ir, &[0x100e, 0x1012, 0x1016], &[0x100e, 0x1012, 0x1016]);
        assert_eq!(before.metrics.gotos, 3);
        let mut candidate = before.clone();
        assert!(terminal_arms::apply(&mut candidate, &layout, Cancellation::NEVER).unwrap());
        clean_labels(&mut candidate, Cancellation::NEVER).unwrap();
        assert_eq!(candidate.metrics.gotos, if fallthrough { 2 } else { 0 });
        for va in [0x1005, 0x100a, 0x100c] {
            let want_jump = fallthrough && va != 0x100c;
            let statement = before
                .stmts
                .iter()
                .position(|statement| {
                    matches!(statement.kind, StmtKind::Goto { .. })
                        && statement.origins.iter().any(|origin| origin.va == va)
                })
                .unwrap();
            let moved = &candidate.stmts[statement];
            assert_eq!(moved.origins, before.stmts[statement].origins);
            assert_eq!(matches!(moved.kind, StmtKind::Goto { .. }), want_jump);
        }
        assert!(ast::check::validate(&candidate, Some(&ir)).is_empty());
        assert_replay(&ir, [&before, &candidate]);
    }
}

#[test]
fn terminal_arm_can_follow_a_conditional_with_two_returns() {
    let code = [
        0x31, 0xc0, 0x85, 0xc9, 0x74, 0x0c, // selector zero jumps to 0x1012
        0x85, 0xd2, 0x74, 0x04, // second test jumps to 0x100e
        0x83, 0xc0, 1, 0xc3, 0x83, 0xc0, 2, 0xc3, 0x83, 0xc0, 4, 0xc3,
    ];
    let ir = lift_fixture(&code);
    let layout = Layout::new(&ir, Cancellation::NEVER).unwrap();
    let mut before = fixture_ast(&ir, &[0x100e, 0x1012], &[0x1006, 0x100e, 0x1012]);
    let StmtKind::Block(roots) = &mut before.stmts[before.body.0 as usize].kind else {
        unreachable!();
    };
    let prefix = roots[1];
    let taken = roots.remove(2);
    let StmtKind::Block(items) = &mut before.stmts[prefix.0 as usize].kind else {
        unreachable!();
    };
    let branch = items[1];
    let fallthrough = items.split_off(2);
    let other = stmt(&mut before, StmtKind::Block(fallthrough), Vec::new());
    let StmtKind::If {
        then, otherwise, ..
    } = &mut before.stmts[branch.0 as usize].kind
    else {
        unreachable!();
    };
    let jump = *then;
    *otherwise = Some(other);
    before.stmts[jump.0 as usize].kind = StmtKind::Block(vec![taken]);
    clean_labels(&mut before, Cancellation::NEVER).unwrap();
    assert_eq!(before.metrics.gotos, 1);

    let mut open = before.clone();
    let StmtKind::If { otherwise, .. } = &mut open.stmts[branch.0 as usize].kind else {
        unreachable!();
    };
    *otherwise = None;
    assert!(!ends_in_transfer(&open, prefix, &mut cfg::Budget::new(Cancellation::NEVER)).unwrap());

    let mut candidate = before.clone();
    assert!(terminal_arms::apply(&mut candidate, &layout, Cancellation::NEVER).unwrap());
    clean_labels(&mut candidate, Cancellation::NEVER).unwrap();
    assert_eq!(candidate.metrics.gotos, 0);
    assert!(ast::check::validate(&candidate, Some(&ir)).is_empty());
    assert_replay(&ir, [&before, &candidate]);
}

#[test]
fn terminal_tail_keeps_alternate_entries_and_the_original_break_owner() {
    let code = [
        0x31, 0xc0, 0x85, 0xc9, 0x75, 7, // optionally enter the continuation at 0x100d
        0x83, 0xc0, 1, // write-back at 0x1006
        0x83, 0xc0, 2, 0xc3, // alternate entry at 0x1009, then return
        0x83, 0xc0, 4, 0x85, 0xd2, 0x74, 0xf2, // first exit to the write-back
        0x83, 0xc0, 8, 0x45, 0x85, 0xc0, 0x74, 0xea, // second exit or fall through
        0x83, 0xc0, 16, 0xeb, 0xe8, // later sibling enters the write-back at 0x1009
    ];
    let ir = lift_fixture(&code);
    let layout = Layout::new(&ir, Cancellation::NEVER).unwrap();
    let mut before = fixture_ast(
        &ir,
        &[0x1006, 0x1009, 0x100d],
        &[0x1006, 0x1009, 0x100d, 0x101c],
    );
    assert_eq!(before.metrics.gotos, 4);
    for siblings in [1..3, 2..4] {
        let mut refused = before.clone();
        group_siblings(&mut refused, siblings);
        assert!(!terminal_tail::apply(&mut refused, &layout, Cancellation::NEVER).unwrap());
    }

    // Make the terminal path leave an existing scope before executing the
    // native return. The added scopes must keep this break's original owner.
    let terminal = before
        .stmts
        .iter()
        .position(|stmt| matches!(stmt.kind, StmtKind::Return(_)))
        .unwrap();
    let ret = StmtId(before.stmts.len() as u32);
    before.stmts.push(before.stmts[terminal].clone());
    before.stmts[terminal].kind = StmtKind::Break { label: None };
    before.stmts[terminal].origins.clear();
    before.stmts[terminal].native_stack_adjust = None;
    let body = before.body;
    let truth = always(&mut before);
    let cond = invert(&mut before, truth, &[]);
    let owner = stmt(
        &mut before,
        StmtKind::DoWhile {
            label: None,
            body,
            condition_effects: None,
            cond,
        },
        Vec::new(),
    );
    before.body = stmt(&mut before, StmtKind::Block(vec![owner, ret]), Vec::new());

    let mut candidate = before.clone();
    assert!(terminal_tail::apply(&mut candidate, &layout, Cancellation::NEVER).unwrap());
    clean_labels(&mut candidate, Cancellation::NEVER).unwrap();
    assert_eq!(candidate.metrics.gotos, 2);
    let StmtKind::DoWhile {
        label: Some(label), ..
    } = candidate.stmts[owner.0 as usize].kind
    else {
        panic!("original owner was unnamed");
    };
    assert!(matches!(
        candidate.stmts[terminal].kind,
        StmtKind::Break { label: Some(bound) } if bound == label
    ));
    assert!(ast::check::validate(&candidate, Some(&ir)).is_empty());
    assert_replay(&ir, [&before, &candidate]);
}

fn expression(ast: &mut FunctionAst, origin: Origin, native: NativeIntrinsic) -> ExprId {
    let id = ExprId(ast.exprs.len() as u32);
    ast.exprs.push(Expr {
        kind: ExprKind::Intrinsic {
            name: "native".into(),
            args: Vec::new(),
            evidence: None,
            native: Some(native),
        },
        width: None,
        ty: None,
        origins: vec![origin],
    });
    id
}

#[test]
fn evidence_join_preserves_a_terminal_transfer_to_another_entry() {
    let code = [
        0x31, 0xc0, 0x85, 0xc9, 0x74, 7, // first branch to the shared return at 0x100d
        0x85, 0xd2, 0x74, 3, // second branch to the return
        0xeb, 0,    // alternate path jumps to a separate entry at 0x100c
        0xc3, // separate entry
        0xb8, 1, 0, 0, 0, 0xc3, // shared return
    ];
    let target = 0x100c;
    let mut ir = lift_fixture(&code);
    ir.instructions.retain(|row| row.source.va != target);
    let layout = Layout::new(&ir, Cancellation::NEVER).unwrap();
    let before = fixture_ast(&ir, &[0x100d], &[0x1006, 0x100a, 0x100d]);
    assert_eq!(before.metrics.gotos, 2);
    let terminal = before
        .stmts
        .iter()
        .position(|node| node.kind == StmtKind::TailTransfer { target_va: target })
        .unwrap();
    let mut candidate = before.clone();
    assert!(
        apply(
            &mut candidate,
            &layout,
            ExitSearch::Evidence,
            Cancellation::NEVER
        )
        .unwrap()
    );
    clean_labels(&mut candidate, Cancellation::NEVER).unwrap();
    assert_eq!(candidate.metrics.gotos, 0);
    assert_eq!(candidate.stmts[terminal], before.stmts[terminal]);
    for rcx in 0..2 {
        for rdx in 0..2 {
            let machine = || {
                let mut m = Machine::strict();
                m.set_register(Gpr::Rcx, rcx);
                m.set_register(Gpr::Rdx, rdx);
                m.set_register(Gpr::Rsp, 0x8008);
                m.map_memory(0x8008, 0x9000_u64.to_le_bytes().to_vec(), true)
                    .unwrap();
                m
            };
            let native = machine().run(&ir, 256);
            for view in [&before, &candidate] {
                let projected = eval::run(view, machine(), 256, Cancellation::NEVER);
                if rcx == 0 || rdx == 0 {
                    let actual = projected.unwrap();
                    let native = native.as_ref().unwrap();
                    assert_eq!(actual.branches, native.branches);
                    assert_eq!(actual.return_address, Some(native.return_address));
                    assert_eq!(actual.machine.register(Gpr::Rax), 1);
                } else {
                    assert!(
                        matches!(&native, Err(ir::evaluate::EvalError::MissingInstruction(va)) if *va == target)
                    );
                    assert!(matches!(
                        projected,
                        Err(eval::Error::TailTransfer { statement, target_va })
                            if statement.0 as usize == terminal && target_va == target
                    ));
                }
            }
        }
    }
    let mut opaque = before;
    opaque.stmts[terminal].kind = StmtKind::Asm {
        va: 0x100a,
        evidence: None,
    };
    assert!(
        !apply(
            &mut opaque,
            &layout,
            ExitSearch::Evidence,
            Cancellation::NEVER
        )
        .unwrap()
    );
}

#[test]
fn evidence_exit_preserves_later_sibling_entries_and_execution() {
    let code = [
        0x31, 0xc0, // xor eax,eax
        0x85, 0xc9, 0x74, 0x0d, // test ecx; je join
        0x83, 0xc0, 1, // add eax,1
        0x85, 0xd2, 0x74, 6, // test edx; je join (second entry)
        0x83, 0xc0, 2, 0x83, 0xc0, 4, // path to the join
        0x45, 0x85, 0xc0, 0x74, 5, // join: test r8d; je return
        0x45, 0x31, 0xc0, 0xeb, 0xec, // clear r8d; jump to second entry
        0xc3,
    ];
    let ir = lift_fixture(&code);
    let layout = Layout::new(&ir, Cancellation::NEVER).unwrap();
    let before = fixture_ast(&ir, &LABELS, &[0x1009, 0x1013, 0x1018, 0x101d]);
    let mut candidate = before.clone();
    assert_eq!(before.metrics.gotos, 4);
    assert!(
        !apply(
            &mut candidate,
            &layout,
            ExitSearch::Shared,
            Cancellation::NEVER
        )
        .unwrap()
    );
    assert!(
        apply(
            &mut candidate,
            &layout,
            ExitSearch::Evidence,
            Cancellation::NEVER
        )
        .unwrap()
    );
    clean_labels(&mut candidate, Cancellation::NEVER).unwrap();
    assert_eq!(candidate.metrics.gotos, 2);
    assert!(candidate.stmts.iter().any(|node| matches!(
        node.kind,
        StmtKind::Goto {
            label: LabelId(0),
            ..
        }
    )));
    assert_replay(&ir, [&before, &candidate]);
    let mut outside = before;
    group_siblings(&mut outside, 0..3);
    assert!(
        !apply(
            &mut outside,
            &layout,
            ExitSearch::Evidence,
            Cancellation::NEVER
        )
        .unwrap()
    );
}

fn assert_replay(ir: &Function, views: [&FunctionAst; 2]) {
    for seed in 0..16 {
        let machine = || {
            let mut m = Machine::strict();
            m.set_register(Gpr::Rcx, seed & 3);
            m.set_register(Gpr::Rdx, (seed >> 2) & 1);
            m.set_register(Gpr::R8, (seed >> 3) & 1);
            m.set_register(Gpr::Rsp, 0x8008);
            m.map_memory(0x8008, 0x9000_u64.to_le_bytes().to_vec(), true)
                .unwrap();
            m
        };
        let native = machine().run(ir, 256).unwrap();
        for ast in views {
            let projected = eval::run(ast, machine(), 512, Cancellation::NEVER).unwrap();
            assert_eq!(projected.branches, native.branches);
            assert_eq!(
                projected.machine.register(Gpr::Rax),
                native.machine.register(Gpr::Rax)
            );
            assert_eq!(projected.machine.flags, native.machine.flags);
            assert_eq!(projected.return_address, Some(native.return_address));
        }
    }
}

#[test]
fn evidence_repeat_keeps_sibling_entries_and_fallthrough() {
    let code = [
        0x31, 0xc0, 0x85, 0xc9, 0x74, 0x0a, // optionally enter the interior at 0x1010
        0x83, 0xc0, 1, 0x83, 0xe9, 1, 0x85, 0xc9, 0x75, 0xf6, // header and first back edge
        0x83, 0xc0, 4, 0x85, 0xd2, // interior, then test edx
        0xba, 0, 0, 0, 0, 0x8d, 0x49, 1, 0x75, 0xe7, // clear edx, inc ecx, second back edge
        0x45, 0x85, 0xc0, 0x74, 5, // after the loop, optionally return at 0x1029
        0x45, 0x31, 0xc0, 0xeb, 0xe7, // clear r8d and reenter the interior at 0x1010
        0xc3,
    ];
    let ir = lift_fixture(&code);
    let layout = Layout::new(&ir, Cancellation::NEVER).unwrap();
    let before = fixture_ast(
        &ir,
        &[0x1006, 0x1010, 0x1029],
        &[0x1006, 0x1010, 0x101f, 0x1029],
    );
    let mut candidate = before.clone();
    assert_eq!(before.metrics.gotos, 5);
    let mut native = before.clone();
    enclose_backward_loops(
        &mut native,
        &layout,
        BackEdgeSearch::Native,
        Cancellation::NEVER,
    )
    .unwrap();
    assert!(
        enclose_backward_loops(
            &mut candidate,
            &layout,
            BackEdgeSearch::Evidence,
            Cancellation::NEVER
        )
        .unwrap()
    );
    clean_labels(&mut candidate, Cancellation::NEVER).unwrap();
    assert_eq!(candidate.metrics.gotos, 3);
    for va in [0x100e, 0x101d] {
        assert!(native.stmts.iter().any(|statement| {
            matches!(
                statement.kind,
                StmtKind::Goto {
                    label: LabelId(0),
                    ..
                }
            ) && statement.origins.iter().any(|origin| origin.va == va)
        }));
        assert!(candidate.stmts.iter().any(|statement| {
            matches!(statement.kind, StmtKind::Continue { label: None })
                && statement.origins.iter().any(|origin| origin.va == va)
        }));
    }
    for va in [0x1004, 0x1027] {
        assert!(candidate.stmts.iter().any(|statement| {
            matches!(
                statement.kind,
                StmtKind::Goto {
                    label: LabelId(1),
                    ..
                }
            ) && statement.origins.iter().any(|origin| origin.va == va)
        }));
    }
    assert_replay(&ir, [&before, &candidate]);

    let mut buried = before;
    group_siblings(&mut buried, 1..3);
    assert!(
        !enclose_backward_loops(
            &mut buried,
            &layout,
            BackEdgeSearch::Evidence,
            Cancellation::NEVER
        )
        .unwrap()
    );
}
