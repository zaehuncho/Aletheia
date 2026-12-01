use super::{
    COMPARISON_SWITCH, Cancellation, DecompiledFunction, ENTRY, Function, Gpr, Width, ast,
    fixture_jump_table, lift_bytes, render_pair, render_pair_with_tables,
};
use crate::decompile::eval;
use crate::ir::deobf::{Input, InputOrigin, MemoryInput, RegisterInput, XmmInput};
use crate::ir::evaluate::{EvalError, Execution, Flags, Machine};
use crate::ir::{
    Location, MaskRegister, Operation, Register, RegisterPart, ScalarLocation, ScalarWidth, Target,
    Value, Xmm,
};

#[test]
fn guarded_jump_table_validation_runs_the_lookup_only_for_in_range_inputs() {
    let mut code = vec![0x83, 0xf9, 2, 0x77, 36, 0x48, 0xba]; // cmp ecx, 2; ja default; mov rdx, table
    code.extend_from_slice(&(ENTRY + 0x100).to_le_bytes());
    code.extend_from_slice(&[0x89, 0xc8, 0x48, 0x8b, 0x04, 0xc2, 0xff, 0xe0]); // eax = ecx; load table slot; jmp rax
    for value in [1, 2, 3, 9] {
        code.extend_from_slice(&[0xb8, value, 0, 0, 0, 0xc3]);
    }
    let mut table = fixture_jump_table(21, Gpr::Rcx, &[23, 29, 35]);
    table.selector.part = RegisterPart::Low32;
    table.compare_va = Some(ENTRY);
    table.guard_va = Some(ENTRY + 3);
    table.default_va = Some(ENTRY + 41);
    let roots = [ENTRY, ENTRY + 23, ENTRY + 29, ENTRY + 35];
    let (ir, _) = lift_bytes(&code, &roots, vec![table.clone()]);
    let (_, view, _) = render_pair_with_tables(&code, &roots, vec![table.clone()]);
    let ast = view.ast.unwrap();
    assert!(
        ast.stmts
            .iter()
            .any(|stmt| matches!(stmt.kind, ast::StmtKind::Switch { guard: Some(_), .. })),
        "{}",
        view.source
    );
    let report = eval::validate(&ast, &ir, 64, Cancellation::NEVER).unwrap();
    assert_eq!(
        report.outcome,
        eval::Outcome::Matched,
        "{report:?}\n{}",
        view.source
    );
    assert_eq!(report.matched_inputs, 64);

    for (selector, value) in [(0, 1), (1, 2), (2, 3), (3, 9)] {
        let state = || {
            let mut machine = input(selector, DATA, 0);
            // The default must work with no table mapping at all.
            if selector < 3 {
                let bytes = table
                    .cases
                    .iter()
                    .flat_map(|case| case.bytes.iter().copied())
                    .collect();
                machine.map_memory(table.table_va, bytes, false).unwrap();
            }
            machine
        };
        let reference = state().run(&ir, MAX_STEPS).unwrap();
        let actual = eval::run(&ast, state(), MAX_STEPS, Cancellation::NEVER).unwrap();
        assert_same_outcome(&actual, &reference, selector);
        assert_eq!(actual.return_value, Some(value));
        assert_eq!(actual.switches, reference.switches);
        assert_eq!(actual.switches.len(), usize::from(selector < 3));
    }
}

#[test]
fn c_switch_requires_a_closed_range_and_dead_dispatch_temporary_registers() {
    use super::{ImportSlots, Renderer, render_with_imports};
    use crate::decompile::render::Dialect;

    let mut code = vec![0x83, 0xf9, 2, 0x77, 36, 0x48, 0xba]; // cmp ecx,2; ja default; mov rdx,table
    code.extend_from_slice(&(ENTRY + 0x100).to_le_bytes());
    code.extend_from_slice(&[0x89, 0xc8, 0x48, 0x8b, 0x04, 0xc2, 0xff, 0xe0]); // mov eax,ecx; table load; jmp rax
    for value in [1, 2, 3, 9] {
        code.extend_from_slice(&[0xb8, value, 0, 0, 0, 0xc3]);
    }
    let mut table = fixture_jump_table(21, Gpr::Rcx, &[23, 29, 35]);
    table.selector.part = RegisterPart::Low32;
    table.compare_va = Some(ENTRY);
    table.guard_va = Some(ENTRY + 3);
    table.default_va = Some(ENTRY + 41);
    table.outside_loader_slots = true;
    let roots = [ENTRY, ENTRY + 23, ENTRY + 29, ENTRY + 35];
    let render = |bytes: &[u8], table| {
        let (ir, decoded) = lift_bytes(bytes, &roots, vec![table]);
        let (frame, stack) = crate::ir::frame::recover(&ir, Ok(None), Cancellation::NEVER).unwrap();
        let (view, _) = render_with_imports(
            "func_1000",
            &ir,
            (&frame, &stack),
            &decoded,
            None,
            (&ImportSlots::default(), Some(Renderer::C), None),
            Cancellation::NEVER,
        )
        .unwrap();
        (ir, view)
    };

    let (ir, view) = render(&code, table.clone());
    assert_eq!(view.dialect, Some(Dialect::C), "{}", view.source);
    assert!(view.source.contains("switch ("), "{}", view.source);
    assert!(view.source.contains("default:"), "{}", view.source);
    assert!(
        !view.source.contains("unresolved_switch_index"),
        "{}",
        view.source
    );
    assert!(!view.source.contains("load_"), "{}", view.source);
    let ast = view.ast.unwrap();
    let replay = eval::validate(&ast, &ir, 64, Cancellation::NEVER).unwrap();
    assert_eq!(replay.outcome, eval::Outcome::Matched, "{replay:?}");

    let mut setup: Vec<_> = ir
        .instructions
        .iter()
        .filter(|instruction| (ENTRY + 5..ENTRY + 21).contains(&instruction.source.va))
        .cloned()
        .collect();
    let mut unrelated = setup[0].clone();
    unrelated.operation = Operation::Move {
        destination: Location::Register {
            register: Register {
                parent: Gpr::R8,
                part: RegisterPart::Full64,
            },
        },
        source: Value::Read {
            location: Location::Memory {
                address: crate::ir::Address {
                    width: crate::ir::AddressWidth::W64,
                    base: Some(Gpr::R9),
                    index: None,
                    scale: 1,
                    displacement: 0,
                },
                width: Width::W64,
            },
        },
        extend: crate::ir::Extend::None,
    };
    setup.insert(0, unrelated);
    assert!(!crate::switches::projects_dispatch(
        &table,
        &setup,
        Location::Register {
            register: Register {
                parent: Gpr::Rax,
                part: RegisterPart::Full64
            },
        },
        true,
        |_| None,
    ));

    let mut live_temporary = code.clone();
    live_temporary[23..29].copy_from_slice(&[0x89, 0xd0, 0x90, 0x90, 0x90, 0xc3]); // mov eax,edx; ret
    let (_, view) = render(&live_temporary, table.clone());
    assert_eq!(view.dialect, Some(Dialect::Evidence));
    let mut missing = table.clone();
    missing.cases.pop();
    let (_, view) = render(&code, missing);
    assert_eq!(view.dialect, Some(Dialect::Evidence));
    table.outside_loader_slots = false;
    let (_, view) = render(&code, table);
    assert_eq!(view.dialect, Some(Dialect::Evidence));
}

#[test]
fn comparison_switches_preserve_branches_and_execute_the_rendered_cases() {
    let mut shared = COMPARISON_SWITCH;
    shared[9] = 7; // Both comparisons enter the same case body.
    for (code, last_value) in [(&COMPARISON_SWITCH, 2), (&shared, 1)] {
        let (ir, view) = lifted_view(code);
        assert!(view.source.contains("switch (ecx)"), "{}", view.source);
        let ast = view.ast.unwrap();
        let ast = serde_json::from_slice(&serde_json::to_vec(&ast).unwrap()).unwrap();
        for (selector, expected, decisions) in [(10, 1, 1), (20, last_value, 2), (0, 0, 2)] {
            let reference = input(selector, DATA, 0).run(&ir, MAX_STEPS).unwrap();
            let actual = eval::run(
                &ast,
                input(selector, DATA, 0),
                MAX_STEPS,
                Cancellation::NEVER,
            )
            .unwrap();
            assert_same_outcome(&actual, &reference, selector);
            assert_eq!(actual.return_value, Some(expected));
            assert_eq!(actual.branches.len(), decisions);
        }
        let report = eval::validate(&ast, &ir, 64, Cancellation::NEVER).unwrap();
        assert_eq!(report.outcome, eval::Outcome::Matched, "{report:?}");
        assert_eq!(report.matched_inputs, 64);
    }
}

#[test]
fn validation_catches_a_changed_switch_case_even_with_an_intact_branch_trace() {
    let (ir, mut ast) = fixture(&COMPARISON_SWITCH);
    let case = ast
        .stmts
        .iter_mut()
        .find_map(|statement| {
            if let ast::StmtKind::Switch {
                cases,
                default: Some(_),
                ..
            } = &mut statement.kind
            {
                cases.iter_mut().find(|case| case.first == 20)
            } else {
                None
            }
        })
        .unwrap();
    case.first = 21;
    let report = eval::validate(&ast, &ir, 64, Cancellation::NEVER).unwrap();
    assert!(
        matches!(
            report.outcome,
            eval::Outcome::Diverged {
                difference: eval::Difference {
                    observable: eval::Observable::Register { register: Gpr::Rax },
                    ..
                },
                ..
            }
        ),
        "{report:?}"
    );
}

#[test]
fn compilation_bounds_visits_to_reused_statement_subtrees() {
    let (ir, view) = lifted_view(&[0xc3]);
    assert_seeded_execution(&ir, &view, seeded_machine, |_| ReplayEnd::Return);
    let mut ast = view.ast.unwrap();
    let original = ast.body;
    let mut body = ast::StmtId(ast.stmts.len() as u32);
    ast.stmts.push(ast::Stmt {
        kind: ast::StmtKind::Comment("reused statement".into()),
        origins: Vec::new(),
        duplicate_of: Some(original),
        native_stack_adjust: None,
    });
    for _ in 0..20 {
        let parent = ast::StmtId(ast.stmts.len() as u32);
        ast.stmts.push(ast::Stmt {
            kind: ast::StmtKind::Block(vec![body, body]),
            origins: Vec::new(),
            duplicate_of: Some(original),
            native_stack_adjust: None,
        });
        body = parent;
    }
    ast.body = body;
    assert!(matches!(
        eval::run(&ast, input(0, DATA, 0), MAX_STEPS, Cancellation::NEVER),
        Err(eval::Error::ControlBudget)
    ));
}
const DATA: u64 = 0x2000;
const STACK: u64 = 0x5000;
const SAVED_RBX: u64 = 0x1234_5678_9abc_def0;
const MAX_STEPS: u32 = 4096;

const REPLAY_GPRS: [Gpr; 8] = [
    Gpr::Rax,
    Gpr::Rbx,
    Gpr::Rcx,
    Gpr::Rdx,
    Gpr::Rdi,
    Gpr::R8,
    Gpr::R9,
    Gpr::Rsp,
];
const REPLAY_XMMS: [Xmm; 7] = [
    Xmm::Xmm0,
    Xmm::Xmm1,
    Xmm::Xmm2,
    Xmm::Xmm19,
    Xmm::Xmm21,
    Xmm::Xmm22,
    Xmm::Xmm30,
];
const REPLAY_MASKS: [MaskRegister; 2] = [MaskRegister::K3, MaskRegister::K4];

pub(in crate::decompile) enum ReplayEnd {
    Return,
    Budget,
    Fault(EvalError),
    Unavailable { ir: EvalError, at: u64 },
}

pub(in crate::decompile) fn seeded_machine(seed: u32) -> Machine {
    let bits = u64::from(seed).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let argument = |shift| bits.rotate_left(shift);
    let mut machine = Machine::strict().with_memory_write_trace();
    let mut stack = vec![0; 0x100];
    stack[0x80..0x88].copy_from_slice(&(ENTRY - 1).to_le_bytes());
    machine.map_memory(STACK, stack, true).unwrap();
    for (register, value) in [
        (Gpr::Rax, bits),
        (Gpr::Rbx, SAVED_RBX),
        (Gpr::Rcx, u64::from(seed)),
        (Gpr::Rdx, u64::from(seed % 17)),
        (Gpr::Rdi, u64::from(seed % 7)),
        (Gpr::R8, argument(15)),
        (Gpr::R9, argument(30)),
        (Gpr::Rsp, STACK + 0x80),
    ] {
        machine.set_register(register, value);
    }
    for (index, register) in REPLAY_XMMS.into_iter().enumerate() {
        let value = u128::from(argument(index as u32));
        machine.set_zmm(register, [value, !value, value, !value]);
    }
    for register in REPLAY_MASKS {
        machine.set_mask(register, u64::from(seed));
    }
    machine.flags = Flags {
        carry: Some(seed & 1 != 0),
        parity: Some(seed & 2 != 0),
        auxiliary: Some(seed & 4 != 0),
        zero: Some(seed & 8 != 0),
        sign: Some(seed & 16 != 0),
        overflow: Some(seed & 32 != 0),
    };
    machine
}

#[track_caller]
pub(in crate::decompile) fn assert_seeded_execution(
    ir: &Function,
    view: &DecompiledFunction,
    state: impl Fn(u32) -> Machine,
    end: impl Fn(u32) -> ReplayEnd,
) {
    let ast = view.ast.as_ref().unwrap();
    let mut returned = 0;
    for seed in 0..64 {
        let reference = state(seed).run(ir, MAX_STEPS);
        let actual = eval::run(ast, state(seed), MAX_STEPS, Cancellation::NEVER);
        match end(seed) {
            ReplayEnd::Return => {
                returned += 1;
                let reference = reference
                    .unwrap_or_else(|error| panic!("IR seed {seed}: {error}\n{}", view.source));
                let actual = actual
                    .unwrap_or_else(|error| panic!("AST seed {seed}: {error}\n{}", view.source));
                let returned = ast
                    .signature
                    .integer_result
                    .map(|width| reference.machine.integer_return_bits(width).unwrap())
                    .or_else(|| {
                        ast.signature
                            .scalar_result
                            .map(|width| reference.machine.scalar_return_bits(width).unwrap())
                    });
                assert_eq!(actual.return_value, returned, "seed {seed}");
                assert_eq!(
                    actual.return_address,
                    Some(reference.return_address),
                    "seed {seed}"
                );
                assert_eq!(
                    actual.branches, reference.branches,
                    "seed {seed}\n{}",
                    view.source
                );
                assert_eq!(actual.switches, reference.switches, "seed {seed}");
                assert_eq!(
                    actual.machine.memory_writes(),
                    reference.machine.memory_writes()
                );
                assert_eq!(actual.machine.flags, reference.machine.flags, "seed {seed}");
                assert_eq!(
                    actual.machine.mxcsr(),
                    reference.machine.mxcsr(),
                    "seed {seed}"
                );
                for register in REPLAY_GPRS {
                    assert_eq!(
                        actual.machine.register(register),
                        reference.machine.register(register),
                        "seed {seed}: {register:?}"
                    );
                }
                for register in REPLAY_XMMS {
                    assert_eq!(
                        actual.machine.zmm(register),
                        reference.machine.zmm(register),
                        "seed {seed}: {register:?}"
                    );
                }
                for register in REPLAY_MASKS {
                    assert_eq!(
                        actual.machine.mask(register),
                        reference.machine.mask(register),
                        "seed {seed}: {register:?}"
                    );
                }
            }
            ReplayEnd::Budget => {
                assert!(
                    matches!(reference, Err(EvalError::StepBudget(_))),
                    "seed {seed}"
                );
                assert!(
                    matches!(actual, Err(eval::Error::StepBudget(MAX_STEPS))),
                    "seed {seed}"
                );
            }
            ReplayEnd::Fault(expected) => {
                assert_eq!(reference.err().as_ref(), Some(&expected), "seed {seed}");
                assert!(
                    matches!(actual, Err(eval::Error::Machine(error)) if error == expected),
                    "seed {seed}"
                );
            }
            ReplayEnd::Unavailable { ir: expected, at } => {
                assert_eq!(reference.err(), Some(expected), "seed {seed}");
                let Err(eval::Error::Statement(id)) = actual else {
                    panic!(
                        "seed {seed}: expected an unresolved AST statement, got {:?}",
                        actual.err()
                    );
                };
                let statement = &ast.stmts[id.0 as usize];
                assert!(matches!(
                    statement.kind,
                    ast::StmtKind::Unresolved { .. } | ast::StmtKind::Asm { .. }
                ));
                assert!(statement.origins.iter().any(|origin| origin.va == at));
            }
        }
    }
    let caller = std::panic::Location::caller();
    println!(
        "{}:{}: 64 paired byte replays, {returned} returns and {} checked stops",
        caller.file(),
        caller.line(),
        64 - returned,
    );
}

const LAZY_STORE: &[u8] = &[
    0x85, 0xc9, 0x74, 13, // test ecx; jump to fallback when zero
    0x83, 0x3a, 7, 0x75, 8, // cmp dword ptr [rdx], 7; jump to fallback otherwise
    0x89, 0x0a, // mov [rdx], ecx
    0xb8, 42, 0, 0, 0, 0xc3, // return 42
    0xb8, 5, 0, 0, 0, 0xc3, // fallback: return 5
];

const PRETEST: &[u8] = &[
    0x31, 0xc0, // xor eax, eax
    0x85, 0xc9, 0x74, 6, // test ecx; jump to return when zero
    0x01, 0xc8, 0xff, 0xc9, // add eax, ecx; dec ecx
    0xeb, 0xf6, 0xc3, // jump to test; ret
];

const LABELED_POSTTEST: &[u8] = &[
    0x31, 0xc0, // xor eax, eax
    0x89, 0xca, // outer body: mov edx, ecx
    0x85, 0xd2, 0x74, 9, // inner: test edx; jump to increment
    0x83, 0xfa, 1, 0x74, 6, // cmp edx, 1; continue to outer latch
    0xff, 0xca, 0xeb, 0xf3, // dec edx; jump to inner header
    0xff, 0xc0, // increment: inc eax
    0xff, 0xc9, 0x75, 0xeb, // latch: dec ecx; jump to outer body if nonzero
    0xc3,
];

const PUSH_POP: &[u8] = &[
    0x53, // push rbx
    0x89, 0xcb, // mov ebx, ecx
    0x89, 0xd8, // mov eax, ebx
    0x5b, // pop rbx
    0xc2, 0x10, 0x00, // ret 16
];

const OVERWRITTEN_STORE: &[u8] = &[
    0x89, 0x0a, // mov [rdx], ecx
    0xc7, 0x02, 7, 0, 0, 0, // mov dword ptr [rdx], 7
    0x89, 0xc8, 0xc3, // mov eax, ecx; ret
];
const ZERO_VECTOR: &[u8] = &[0x66, 0x0f, 0xef, 0xc0, 0xc3]; // pxor xmm0, xmm0; ret

const TWO_ENTRY_CYCLE: &[u8] = &[
    0x31, 0xc0, // xor eax, eax
    0x45, 0x85, 0xc0, 0x74, 8, // choose entry B or C using r8d
    0xff, 0xc0, 0x89, 0x02, // B at 7: inc eax; mov [rdx], eax
    0xff, 0xc9, 0x74, 7, // dec ecx; jump to return if zero
    0x83, 0xc0, 2, 0xff, 0xc9, // C at 15: add eax, 2; dec ecx
    0x75, 0xf1, 0xc3, // jump to B if nonzero; ret
];

fn lifted_view(code: &[u8]) -> (Function, DecompiledFunction) {
    let (_, view, _) = render_pair(code);
    let (ir, _) = lift_bytes(code, &[ENTRY], Vec::new());
    (ir, view)
}

fn fixture(code: &[u8]) -> (Function, ast::FunctionAst) {
    let (ir, view) = lifted_view(code);
    assert_eq!(view.control_flow.unwrap().gotos, 0, "{}", view.source);
    (ir, view.ast.unwrap())
}

fn opaque_vector_fixture() -> (Function, ast::FunctionAst) {
    let (ir, mut ast) = fixture(ZERO_VECTOR);
    let native = ast
        .exprs
        .iter_mut()
        .find_map(|expr| match &mut expr.kind {
            ast::ExprKind::Intrinsic { native, .. }
                if matches!(native, Some(ast::NativeIntrinsic::VectorEffect { .. })) =>
            {
                Some(native)
            }
            _ => None,
        })
        .unwrap();
    *native = None;
    (ir, ast)
}

fn input(ecx: u32, rdx: u64, stored: u32) -> Machine {
    let mut machine = Machine::strict().with_memory_write_trace();
    machine.set_register(Gpr::Rcx, u64::from(ecx));
    machine.set_register(Gpr::Rdx, rdx);
    machine.set_register(Gpr::Rbx, SAVED_RBX);
    machine.map_stack(STACK, 32, STACK + 16, ENTRY - 1).unwrap();
    machine
        .map_memory(DATA, stored.to_le_bytes().to_vec(), true)
        .unwrap();
    machine
}

fn assert_same_outcome(actual: &eval::Execution, reference: &Execution, seed: u32) {
    assert_eq!(
        actual.return_value,
        Some(reference.machine.register(Gpr::Rax)),
        "seed {seed}"
    );
    assert_eq!(actual.branches, reference.branches, "seed {seed}");
    assert_eq!(
        actual.return_address,
        Some(reference.return_address),
        "seed {seed}"
    );
    assert_eq!(
        actual.machine.memory_writes(),
        reference.machine.memory_writes(),
        "seed {seed}"
    );
    assert_eq!(actual.machine.flags, reference.machine.flags, "seed {seed}");
    for register in [Gpr::Rax, Gpr::Rcx, Gpr::Rdx, Gpr::Rbx, Gpr::Rsp] {
        assert_eq!(
            actual.machine.register(register),
            reference.machine.register(register),
            "seed {seed}, {register:?}"
        );
    }
    assert_eq!(
        actual.machine.read_memory(DATA, Width::W32),
        reference.machine.read_memory(DATA, Width::W32),
        "seed {seed}"
    );
}

#[test]
fn integer_leaves_match_ir_for_64_seeded_inputs_each() {
    for (code, loop_count) in [
        (LAZY_STORE, None),
        (PRETEST, Some(0)),
        (LABELED_POSTTEST, Some(1)),
        (PUSH_POP, None),
        (OVERWRITTEN_STORE, None),
    ] {
        let (ir, ast) = fixture(code);
        // Serialized Evidence retains the data consumed by the interpreter.
        let ast = serde_json::from_slice(&serde_json::to_vec(&ast).unwrap()).unwrap();
        for seed in 0..64_u32 {
            let mixed = seed.wrapping_mul(0x9e37_79b9).rotate_left(13);
            let ecx = loop_count.map_or_else(
                || if seed.is_multiple_of(4) { 0 } else { mixed },
                |offset| offset + mixed % 9,
            );
            // Speculatively running the right operand would fault for these inputs.
            let rdx = if code == LAZY_STORE && ecx == 0 {
                DATA + 0x1000
            } else {
                DATA
            };
            let stored = if seed.is_multiple_of(3) { 7 } else { !mixed };
            let reference = input(ecx, rdx, stored).run(&ir, MAX_STEPS).unwrap();
            let actual = eval::run(
                &ast,
                input(ecx, rdx, stored),
                MAX_STEPS,
                Cancellation::NEVER,
            )
            .unwrap_or_else(|error| panic!("seed {seed} failed: {error}"));
            assert_same_outcome(&actual, &reference, seed);
        }
    }
}

#[test]
fn named_jumps_follow_both_entries_to_a_lifted_cycle() {
    let (ir, view) = lifted_view(TWO_ENTRY_CYCLE);
    assert_eq!(view.control_flow.unwrap().gotos, 1, "{}", view.source);
    assert!(view.source.contains("/* multi-entry loop */"));
    let ast = view.ast.unwrap();
    for seed in 0..64_u32 {
        let mixed = seed.wrapping_mul(0x9e37_79b9).rotate_left(13);
        let state = || {
            let mut machine = input(1 + mixed % 17, DATA, !mixed);
            machine.set_register(Gpr::R8, u64::from(mixed & 1));
            machine
        };
        let reference = state().run(&ir, MAX_STEPS).unwrap();
        let actual = eval::run(&ast, state(), MAX_STEPS, Cancellation::NEVER)
            .unwrap_or_else(|error| panic!("seed {seed}: {error}\n{}", view.source));
        assert_same_outcome(&actual, &reference, seed);
    }
}

#[test]
fn named_jumps_honor_the_budget_and_reject_missing_definitions() {
    let (ir, view) = lifted_view(&[0xeb, 0xfe]); // jmp to the entry
    assert_seeded_execution(&ir, &view, seeded_machine, |_| ReplayEnd::Budget);
    assert!(view.control_flow.unwrap().gotos > 0, "{}", view.source);
    let mut ast = view.ast.unwrap();
    assert!(matches!(
        eval::run(&ast, input(1, DATA, 0), 20, Cancellation::NEVER),
        Err(eval::Error::StepBudget(20))
    ));
    let label = ast
        .stmts
        .iter_mut()
        .find_map(|statement| {
            if let ast::StmtKind::Label(label) = statement.kind {
                statement.kind = ast::StmtKind::Comment("removed label definition".into());
                Some(label)
            } else {
                None
            }
        })
        .unwrap();
    assert!(matches!(
        eval::run(&ast, input(1, DATA, 0), 20, Cancellation::NEVER),
        Err(eval::Error::UndefinedLabel(actual)) if actual == label
    ));
}

#[test]
fn native_return_checks_the_caller_slot_and_adjusts_the_stack() {
    let (_, ast) = fixture(PUSH_POP);
    let execution = eval::run(&ast, input(9, DATA, 7), MAX_STEPS, Cancellation::NEVER).unwrap();
    assert_eq!(execution.machine.register(Gpr::Rsp), STACK + 16 + 8 + 16);
    assert_eq!(execution.machine.register(Gpr::Rbx), SAVED_RBX);
    assert_eq!(execution.return_address, Some(ENTRY - 1));
    let [write] = execution.machine.memory_writes().unwrap() else {
        panic!("expected one push")
    };
    assert_eq!(write.source.va, ENTRY);
    assert_eq!(write.address, STACK + 8);
    assert_eq!(write.bytes, SAVED_RBX.to_le_bytes().map(Some));

    let (ir, view) = lifted_view(&[0xc7, 0x04, 0x24, 0, 0, 0, 0, 0xc3]); // overwrite the return slot; ret
    assert_seeded_execution(&ir, &view, seeded_machine, |_| {
        ReplayEnd::Fault(EvalError::ReturnFrame(ENTRY + 7))
    });
}

#[test]
fn write_trace_detects_a_fold_that_preserves_final_memory() {
    let (ir, mut ast) = fixture(OVERWRITTEN_STORE);
    let reference = input(11, DATA, 7).run(&ir, MAX_STEPS).unwrap();
    let actual = eval::run(&ast, input(11, DATA, 7), MAX_STEPS, Cancellation::NEVER).unwrap();
    assert_eq!(
        actual.machine.memory_writes(),
        reference.machine.memory_writes()
    );
    let [first, last] = reference.machine.memory_writes().unwrap() else {
        panic!("expected two writes")
    };
    assert_eq!((first.source.va, last.source.va), (ENTRY, ENTRY + 2));
    assert_eq!((first.address, last.address), (DATA, DATA));
    assert_eq!(first.bytes, 11_u32.to_le_bytes().map(Some));
    assert_eq!(last.bytes, 7_u32.to_le_bytes().map(Some));

    for expr in &mut ast.exprs {
        if let ast::ExprKind::Intrinsic {
            native: Some(ast::NativeIntrinsic::IntegerEffect { source, operation }),
            ..
        } = &mut expr.kind
            && source.va == ENTRY
        {
            **operation = Operation::Nop;
        }
    }
    let changed = eval::run(&ast, input(11, DATA, 7), MAX_STEPS, Cancellation::NEVER).unwrap();
    assert_eq!(changed.return_value, actual.return_value);
    assert_eq!(changed.machine.read_memory(DATA, Width::W32), Ok(7));
    assert_eq!(
        changed.machine.memory_writes(),
        Some(std::slice::from_ref(last))
    );
}

#[test]
fn an_incorrect_constant_return_disagrees_with_ir() {
    let (ir, mut ast) = fixture(LAZY_STORE);
    for expr in &mut ast.exprs {
        if matches!(
            expr.kind,
            ast::ExprKind::Intrinsic {
                native: Some(ast::NativeIntrinsic::ReturnValue { .. }),
                ..
            }
        ) {
            expr.kind = ast::ExprKind::Const {
                bits: 6,
                present: ast::Presentation::UnsignedDecimal,
            };
        }
    }
    let reference = input(0, DATA, 0).run(&ir, MAX_STEPS).unwrap();
    let actual = eval::run(&ast, input(0, DATA, 0), MAX_STEPS, Cancellation::NEVER).unwrap();
    assert_eq!(reference.machine.register(Gpr::Rax), 5);
    assert_eq!(actual.return_value, Some(6));
    assert_eq!(actual.branches, reference.branches);
}

#[test]
fn integer_leaf_execution_honors_limits_and_rejects_opaque_effects() {
    let (_, ast) = fixture(PRETEST);
    assert!(matches!(
        eval::run(&ast, input(1, DATA, 0), 1, Cancellation::NEVER),
        Err(eval::Error::StepBudget(1))
    ));
    assert!(matches!(
        eval::run(
            &ast,
            input(1, DATA, 0),
            MAX_STEPS,
            Cancellation::new(&|| true)
        ),
        Err(eval::Error::Cancelled(_))
    ));
    let (ir, view) = lifted_view(ZERO_VECTOR);
    assert_seeded_execution(&ir, &view, seeded_machine, |_| ReplayEnd::Return);
    let (_, vector) = opaque_vector_fixture();
    assert!(matches!(
        eval::run(&vector, input(1, DATA, 0), MAX_STEPS, Cancellation::NEVER),
        Err(eval::Error::Expression(_))
    ));
}

#[test]
fn validation_checks_the_raw_scalar_return_independently_of_its_ast_expression() {
    for (prefix, width, left, right, expected) in [
        (
            0xf3,
            ScalarWidth::W32,
            u64::from(1.25_f32.to_bits()),
            u64::from(2.5_f32.to_bits()),
            u64::from(3.75_f32.to_bits()),
        ),
        (
            0xf2,
            ScalarWidth::W64,
            1.25_f64.to_bits(),
            2.5_f64.to_bits(),
            3.75_f64.to_bits(),
        ),
    ] {
        let (ir, ast) = fixture(&[prefix, 0x0f, 0x58, 0xc1, 0xc3]); // addss/addsd xmm0, xmm1; ret
        let mut ast: ast::FunctionAst =
            serde_json::from_slice(&serde_json::to_vec(&ast).unwrap()).unwrap();
        assert_eq!(ast.signature.scalar_result, Some(width));
        let mut machine = input(0, DATA, 0);
        machine.set_xmm(Xmm::Xmm0, u128::from(left));
        machine.set_xmm(Xmm::Xmm1, u128::from(right));
        let execution = eval::run(&ast, machine, MAX_STEPS, Cancellation::NEVER).unwrap();
        assert_eq!(execution.return_value, Some(expected));
        let report = eval::validate(&ast, &ir, 64, Cancellation::NEVER).unwrap();
        assert_eq!(report.outcome, eval::Outcome::Matched, "{report:?}");
        assert_eq!(report.matched_inputs, 64);

        let returned = ast
            .exprs
            .iter_mut()
            .find(|expr| {
                matches!(
                    expr.kind,
                    ast::ExprKind::Intrinsic {
                        native: Some(ast::NativeIntrinsic::ScalarReturnValue { .. }),
                        ..
                    }
                )
            })
            .unwrap();
        returned.kind = ast::ExprKind::Const {
            bits: u64::MAX,
            present: ast::Presentation::UnsignedDecimal,
        };
        let report = eval::validate(&ast, &ir, 64, Cancellation::NEVER).unwrap();
        assert!(
            matches!(
                report.outcome,
                eval::Outcome::Diverged {
                    difference: eval::Difference {
                        observable: eval::Observable::ReturnValue,
                        ..
                    },
                    ..
                }
            ),
            "{report:?}"
        );
    }
}

#[test]
fn validation_executes_setcc_and_conditional_moves() {
    let code = [
        0x85, 0xc9, // test ecx, ecx
        0x0f, 0x95, 0xc0, // setne al
        0x0f, 0xb6, 0xc0, // movzx eax, al
        0x0f, 0x45, 0xc2, // cmovne eax, edx
        0xc3,
    ];
    let (ir, ast) = fixture(&code);
    let report = eval::validate(&ast, &ir, 64, Cancellation::NEVER).unwrap();
    assert_eq!(report.outcome, eval::Outcome::Matched, "{report:?}");
    assert_eq!(report.matched_inputs, 64);
    for (selector, expected) in [(0, 0), (1, DATA)] {
        let actual = eval::run(
            &ast,
            input(selector, DATA, 0),
            MAX_STEPS,
            Cancellation::NEVER,
        )
        .unwrap();
        assert_eq!(actual.return_value, Some(expected));
    }
}

#[test]
fn ast_integer_faults_match_the_original_instruction() {
    let unsigned = &[0x89, 0xc8, 0x31, 0xd2, 0x41, 0xf7, 0xf0, 0xc3]; // eax=ecx; edx=0; div r8d
    let signed = &[0x89, 0xc8, 0x99, 0x41, 0xf7, 0xf8, 0xc3]; // eax=ecx; cdq; idiv r8d
    let cmov = &[0x31, 0xc0, 0x0f, 0x45, 0x02, 0xc3]; // xor eax,eax; cmovne eax,[rdx]
    let unmapped = DATA + 0x100;
    let cases = [
        (
            unsigned.as_slice(),
            1,
            0,
            EvalError::DivideByZero(ENTRY + 4),
        ),
        (
            signed.as_slice(),
            i32::MIN as u32,
            u64::from(u32::MAX),
            EvalError::DivideOverflow(ENTRY + 3),
        ),
        (
            cmov.as_slice(),
            0,
            0,
            EvalError::Memory {
                access: "read",
                address: unmapped,
                bytes: 4,
            },
        ),
    ];
    for (code, ecx, r8, fault) in cases {
        let (ir, ast) = fixture(code);
        for seed in 0..64_u32 {
            let state = || {
                let mut machine = input(ecx, unmapped, seed);
                machine.set_register(Gpr::R8, r8);
                machine.set_register(Gpr::R9, u64::from(seed.wrapping_mul(0x9e37_79b9)));
                machine
            };
            assert_eq!(
                state().run(&ir, MAX_STEPS).err().as_ref(),
                Some(&fault),
                "seed {seed}"
            );
            assert!(
                matches!(
                    eval::run(&ast, state(), MAX_STEPS, Cancellation::NEVER),
                    Err(eval::Error::Machine(actual)) if actual == fault
                ),
                "seed {seed}"
            );
        }
    }
}

#[test]
fn validation_replays_direct_and_indirect_call_events() {
    let mut code = vec![
        0x85, 0xc9, 0x74, 8, // skip the first call when ecx is zero
        0x41, 0x89, 0xc9, // mov r9d, ecx
        0xe8, 0xf4, 0x0f, 0, 0, // direct call to entry + 0x1000
        0x89, 0xc1, // mov ecx, eax, consuming the first synthetic result
        0x48, 0xba, // mov rdx, target
    ];
    code.extend_from_slice(&(ENTRY + 0x2000).to_le_bytes());
    code.extend_from_slice(&[0xff, 0xd2, 0x83, 0xc0, 1, 0xc3]); // call rdx; add eax, 1; ret
    let (ir, mut ast) = fixture(&code);
    let report = eval::validate(&ast, &ir, 64, Cancellation::NEVER).unwrap();
    assert_eq!(report.matched_inputs, 64, "{report:?}");
    assert_eq!(report.outcome, eval::Outcome::Matched);

    let changed = ast
        .exprs
        .iter_mut()
        .find_map(|expr| match &mut expr.kind {
            ast::ExprKind::Intrinsic {
                native:
                    Some(ast::NativeIntrinsic::Call {
                        target: target @ Target::Indirect { .. },
                        ..
                    }),
                ..
            } => Some(target),
            _ => None,
        })
        .unwrap();
    *changed = Target::Direct { va: ENTRY + 0x3000 };
    let report = eval::validate(&ast, &ir, 64, Cancellation::NEVER).unwrap();
    assert_eq!(report.matched_inputs, 0);
    assert!(
        matches!(
            report.outcome,
            eval::Outcome::Diverged {
                input: 0,
                difference: eval::Difference {
                    observable: eval::Observable::Call,
                    event: Some(0),
                    ..
                },
            }
        ),
        "{report:?}"
    );
}

#[test]
fn validation_detects_a_stale_load_across_an_external_call() {
    let (ir, mut ast) = fixture(&[
        0x53, 0x56, // push rbx; push rsi
        0x48, 0x83, 0xec, 0x28, // reserve aligned home space
        0x48, 0x89, 0xcb, // mov rbx, rcx
        0x8b, 0x33, // mov esi, [rbx]
        0xe8, 0xf0, 0x0f, 0, 0, // call entry + 0x1000
        0x8b, 0x03, // mov eax, [rbx]
        0x48, 0x83, 0xc4, 0x28, 0x5e, 0x5b, 0xc3,
    ]);
    let validate = |ast: &ast::FunctionAst, address, read_only| {
        let memory = MemoryInput {
            va: address,
            bytes: vec![0x15, 0x14, 0x13, 0x12, 0x11, 0x10, 0x09, 0x08],
        };
        let (pages, memory) = if read_only {
            (vec![memory], Vec::new())
        } else {
            (Vec::new(), vec![memory])
        };
        let input = Input {
            index: 0,
            origin: InputOrigin::Supplied,
            registers: [Gpr::Rcx, Gpr::Rdx]
                .map(|register| RegisterInput {
                    register,
                    value: address,
                })
                .to_vec(),
            xmm: Vec::new(),
            memory,
        };
        eval::validate_inputs(ast, &ir, vec![input], pages, Cancellation::NEVER).unwrap()
    };
    let writable = eval::ARGUMENT_AREA + 32;
    let report = validate(&ast, writable, false);
    assert_eq!(report.outcome, eval::Outcome::Matched, "{report:?}");

    let reload = ast.exprs.iter_mut().find_map(|expr| match &mut expr.kind {
        ast::ExprKind::Intrinsic {
            native: Some(ast::NativeIntrinsic::IntegerEffect { source, operation }),
            ..
        } if source.va == ENTRY + 16 => Some(operation.as_mut()),
        _ => None,
    });
    let Some(Operation::Move { source, .. }) = reload else {
        panic!("expected the reload after the call");
    };
    *source = Value::Read {
        location: Location::Register {
            register: Register {
                parent: Gpr::Rsi,
                part: RegisterPart::Low32,
            },
        },
    };
    let report = validate(&ast, writable, false);
    assert_eq!(report, validate(&ast, writable, false));
    assert!(
        matches!(
            report.outcome,
            eval::Outcome::Diverged {
                difference: eval::Difference {
                    observable: eval::Observable::Register { register: Gpr::Rax },
                    ..
                },
                ..
            }
        ),
        "{report:?}"
    );
    let report = validate(&ast, DATA, true);
    assert_eq!(report.outcome, eval::Outcome::Matched, "{report:?}");
}

#[test]
fn validation_detects_changed_scalar_arguments_at_their_call_event() {
    let (ir, mut ast) = fixture(&[
        0xf3, 0x0f, 0x10, 0xca, // movss xmm1, xmm2
        0xe8, 0xf7, 0x0f, 0, 0, // call entry + 0x1000
        0xc3,
    ]);
    let supplied = || {
        (0..64_u32)
            .map(|seed| Input {
                index: seed,
                origin: InputOrigin::Supplied,
                registers: Vec::new(),
                xmm: vec![
                    XmmInput {
                        register: Xmm::Xmm2,
                        low: u64::from(1_f32.to_bits() + seed),
                        high: 0,
                    },
                    XmmInput {
                        register: Xmm::Xmm3,
                        low: u64::from(2_f32.to_bits() + seed),
                        high: 0,
                    },
                ],
                memory: Vec::new(),
            })
            .collect()
    };
    let validate = |ast: &ast::FunctionAst| {
        eval::validate_inputs(ast, &ir, supplied(), Vec::new(), Cancellation::NEVER).unwrap()
    };
    let report = validate(&ast);
    assert_eq!(report.outcome, eval::Outcome::Matched, "{report:?}");
    assert_eq!(report.matched_inputs, 64);
    let move_op = ast.exprs.iter_mut().find_map(|expr| match &mut expr.kind {
        ast::ExprKind::Intrinsic {
            native: Some(ast::NativeIntrinsic::VectorEffect { operation, .. }),
            ..
        } => Some(operation.as_mut()),
        _ => None,
    });
    let Some(Operation::ScalarMove { source, .. }) = move_op else {
        panic!("expected a modeled scalar argument move");
    };
    *source = ScalarLocation::Xmm {
        register: Xmm::Xmm3,
    };
    let report = validate(&ast);
    assert!(
        matches!(
            report.outcome,
            eval::Outcome::Diverged {
                input: 0,
                difference: eval::Difference {
                    observable: eval::Observable::Call,
                    event: Some(0),
                    ..
                },
            }
        ),
        "{report:?}"
    );
}

#[test]
fn validation_reports_changed_writes_and_unsupported_runs() {
    let (ir, mut ast) = fixture(&[
        0x89, 0x4c, 0x24, 8, // mov [rsp+8], ecx
        0xc7, 0x44, 0x24, 8, 7, 0, 0, 0, // overwrite the same slot with seven
        0x89, 0xc8, 0xc3, // mov eax, ecx; ret
    ]);
    let report = eval::validate(&ast, &ir, 64, Cancellation::NEVER).unwrap();
    assert_eq!(report.outcome, eval::Outcome::Matched, "{report:?}");
    let changed = ast
        .exprs
        .iter_mut()
        .find_map(|expr| match &mut expr.kind {
            ast::ExprKind::Intrinsic {
                native: Some(ast::NativeIntrinsic::IntegerEffect { source, operation }),
                ..
            } if source.va == ENTRY => Some(operation),
            _ => None,
        })
        .unwrap();
    **changed = Operation::Nop;
    let report = eval::validate(&ast, &ir, 64, Cancellation::NEVER).unwrap();
    assert!(
        matches!(
            report.outcome,
            eval::Outcome::Diverged {
                input: 0,
                difference: eval::Difference {
                    observable: eval::Observable::MemoryWrite,
                    event: Some(0),
                    ..
                },
            }
        ),
        "{report:?}"
    );

    let (ir, ast) = opaque_vector_fixture();
    let report = eval::validate(&ast, &ir, 64, Cancellation::NEVER).unwrap();
    assert!(
        matches!(
            report.outcome,
            eval::Outcome::Inconclusive {
                evaluator: eval::Evaluator::Ast,
                ..
            }
        ),
        "{report:?}"
    );
}
