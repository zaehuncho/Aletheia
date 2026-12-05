use super::{Plan, Reason, classify};
use crate::cancellation::Cancellation;
use crate::decompile::native::register_name;
use crate::decompile::native::tests::{ReplayEnd, assert_seeded_execution, seeded_machine};
use crate::decompile::render::{Dialect, TokenKind};
use crate::decompile::{DecompiledFunction, Renderer, ast};
use crate::disasm;
use crate::ir::evaluate::Machine;
use crate::ir::flow::{Layout, Ssa};
use crate::ir::liveness::RegSet;
use crate::ir::{Function, Gpr, Register, RegisterPart};

#[path = "../../../../../tests/ast_setcc/bytes.rs"]
mod bytes;

const ENTRY: u64 = 0x1_4000_1000;
const DATA: u64 = 0x4000;

fn lift(code: &[u8]) -> (Function, Vec<disasm::Instruction>) {
    let decoded = disasm::disassemble_recursive(code, ENTRY, &[ENTRY], 64);
    let ir = crate::ir::lift_function(
        Some(0x1_4000_0000),
        ENTRY,
        &decoded,
        Vec::new(),
        Cancellation::NEVER,
    )
    .unwrap();
    (ir, decoded)
}

fn render(code: &[u8], renderer: Renderer) -> (Function, DecompiledFunction) {
    let (ir, decoded) = lift(code);
    let (frame, stack) = crate::ir::frame::recover(&ir, Ok(None), Cancellation::NEVER).unwrap();
    let view = crate::decompile::native::render_with_imports(
        "func_1000",
        &ir,
        (&frame, &stack),
        &decoded,
        None,
        (&Default::default(), Some(renderer), None),
        Cancellation::NEVER,
    )
    .unwrap()
    .0;
    (ir, view)
}

/// The reason or plan of each conditional instruction in `code`.
fn plans(code: &[u8]) -> Vec<Result<Plan, Reason>> {
    let (ir, _) = lift(code);
    let layout = Layout::new(&ir, Cancellation::NEVER).unwrap();
    let ssa = Ssa::build(&layout, Cancellation::NEVER).unwrap();
    classify(&layout, &ssa, Cancellation::NEVER)
        .unwrap()
        .into_values()
        .map(|plan| plan.map(|(_, plan)| plan))
        .collect()
}

fn machine_identifier(name: &str) -> bool {
    if matches!(name, "flags" | "eflags" | "rflags" | "rip" | "eip") {
        return true;
    }
    RegSet::ALL.gprs().any(|parent| {
        [
            RegisterPart::Full64,
            RegisterPart::Low32,
            RegisterPart::Low16,
            RegisterPart::Low8,
            RegisterPart::High8,
        ]
        .into_iter()
        .any(|part| register_name(Register { parent, part }) == name)
    })
}

/// Admitted C with a valid AST, source lines for conditional effects, no
/// register or flag names, and the same AST and IR results on 64 inputs.
#[track_caller]
fn assert_c(code: &[u8], state: impl Fn(u32) -> Machine) -> DecompiledFunction {
    let (ir, c) = render(code, Renderer::C);
    assert_eq!(
        c.dialect,
        Some(Dialect::C),
        "{:?}\n{}",
        c.warnings,
        c.source
    );
    let tree = c.ast.as_ref().unwrap();
    assert!(
        ast::check::validate(tree, Some(&ir)).is_empty(),
        "{}",
        c.source
    );
    assert!(!c.tokens.is_empty());
    for token in &c.tokens {
        let text = &c.source[token.start..token.start + token.len];
        assert!(
            token.kind != TokenKind::Identifier || !machine_identifier(text),
            "machine identifier {text}\n{}",
            c.source
        );
    }
    for instruction in &ir.instructions {
        if matches!(
            instruction.operation,
            crate::ir::Operation::SetCondition { .. }
                | crate::ir::Operation::ConditionalMove { .. }
        ) {
            let va = instruction.source.va;
            assert!(
                c.source_locations
                    .iter()
                    .any(|location| location.address == va),
                "no source line for {va:#x}\n{}",
                c.source
            );
            // The conditional expression also cites its flag definition.
            assert!(
                tree.exprs.iter().any(|expr| {
                    expr.origins.first().is_some_and(|origin| origin.va == va)
                        && expr
                            .origins
                            .iter()
                            .any(|origin| origin.role == ast::Role::Folded)
                }),
                "{va:#x} has no folded flag definition\n{}",
                c.source
            );
        }
    }
    assert_seeded_execution(&ir, &c, state, |_| ReplayEnd::Return);
    c
}

#[track_caller]
fn assert_evidence(code: &[u8]) -> DecompiledFunction {
    let (_, c) = render(code, Renderer::C);
    let (_, evidence) = render(code, Renderer::Ast);
    assert_eq!(c.dialect, Some(Dialect::Evidence), "{}", c.source);
    assert_eq!(c.source, evidence.source);
    assert!(
        c.warnings
            .iter()
            .any(|warning| warning.contains("current C renderer")),
        "{:?}",
        c.warnings
    );
    c
}

#[test]
fn renders_typed_register_predicates() {
    let c = assert_c(bytes::MOVZX_LESS, seeded_machine);
    assert!(c.source.contains("(int32_t)"), "{}", c.source);
    assert!(c.source.contains(" < "), "{}", c.source);
    assert!(!c.source.contains("cond_"), "{}", c.source);

    let c = assert_c(bytes::TEST_SIGN, seeded_machine);
    assert!(c.source.contains("(int32_t)"), "{}", c.source);
    assert!(c.source.contains(" < 0"), "{}", c.source);
}

// mov rax, rcx; cmp r8d, r9d
const CONDITIONAL_MOVE_SETUP: &[u8] = &[0x48, 0x8b, 0xc1, 0x45, 0x3b, 0xc1];

#[test]
fn projects_register_source_conditional_moves_at_the_destination_width() {
    // An explicit full-width result makes the untouched high bits observable.
    let result = &[0x48, 0x8b, 0xc0, 0xc3]; // mov rax, rax; ret
    for (move_encoding, width) in [
        (&[0x66, 0x0f, 0x4c, 0xc2][..], 16), // cmovl ax, dx
        (&[0x0f, 0x4c, 0xc2][..], 32),       // cmovl eax, edx
        (&[0x48, 0x0f, 0x4c, 0xc2][..], 64), // cmovl rax, rdx
        // Reading edx supplies the second ABI slot for the self-move case.
        (&[0x0f, 0x4c, 0xc0, 0x85, 0xd2][..], 32), // cmovl eax, eax; test edx, edx
    ] {
        let code = [CONDITIONAL_MOVE_SETUP, move_encoding, result].concat();
        assert_eq!(plans(&code), [Ok(Plan::Direct)]);
        let c = assert_c(&code, |seed| {
            let mut state = seeded_machine(seed);
            state.set_register(Gpr::Rcx, 0x8324_5678_1234_5678);
            state.set_register(Gpr::Rdx, 0xfedc_ba98_7654_3210);
            state.set_register(Gpr::R8, u64::from(seed.rotate_right(1)));
            state.set_register(Gpr::R9, 0);
            state
        });
        assert!(c.source.contains(" ? "), "{}", c.source);
        assert!(
            c.source.contains(&format!("(uint{width}_t)")),
            "{}",
            c.source
        );
    }
}

#[test]
fn captures_the_compare_before_conditional_move_operands_are_overwritten() {
    let code = [
        CONDITIONAL_MOVE_SETUP,
        &[
            0x41, 0xb8, 0x05, 0, 0, 0, // mov r8d, 5
            0x48, 0x0f, 0x4c, 0xc2, // cmovl rax, rdx
            0xc3, // ret
        ],
    ]
    .concat();
    assert_eq!(plans(&code), [Ok(Plan::Captured)]);
    let c = assert_c(&code, seeded_machine);
    assert!(c.source.contains("cond_"), "{}", c.source);
}

#[test]
fn conditional_move_with_a_memory_source_stays_in_evidence() {
    let code = [
        CONDITIONAL_MOVE_SETUP,
        &[0x0f, 0x4c, 0x02, 0xc3], // cmovl eax, dword ptr [rdx]
    ]
    .concat();
    assert_evidence(&code);
}

#[test]
fn merges_a_high_byte_destination_with_live_lanes() {
    let c = assert_c(bytes::HIGH_BYTE_GREATER, seeded_machine);
    assert!(c.source.contains(" << 8)"), "{}", c.source);
    assert!(c.source.contains(" & 0x"), "{}", c.source);
}

#[test]
fn captures_a_clobbered_operand_at_the_flag_definition() {
    let c = assert_c(bytes::CLOBBERED_LESS, seeded_machine);
    let capture = format!("cond_{:x}", ENTRY + 9);
    let lines: Vec<_> = c.source.lines().collect();
    let line_of = |va| {
        c.source_locations
            .iter()
            .find(|location| location.address == va)
            .map(|location| location.line)
            .unwrap()
    };
    // The compare assigns the boolean; the redefined operand folds into a
    // later constant, and the setcc reads only the captured boolean.
    let (compare, setcc) = (line_of(ENTRY + 2), line_of(ENTRY + 9));
    assert!(compare < setcc, "{}", c.source);
    assert!(
        c.ast
            .as_ref()
            .unwrap()
            .elided
            .iter()
            .any(|entry| entry.va == ENTRY + 4),
        "{}",
        c.source
    );
    assert!(
        lines[compare - 1].contains(&format!("{capture} = ")),
        "{}",
        c.source
    );
    assert!(lines[setcc - 1].contains(&capture), "{}", c.source);
    assert!(
        c.source.contains(&format!("uint8_t {capture};")),
        "{}",
        c.source
    );
}

#[test]
fn captures_when_a_partial_write_sits_between_compare_and_setcc() {
    let c = assert_c(bytes::PARTIAL_WRITE_IN_GAP, seeded_machine);
    assert!(
        c.source.contains(&format!("cond_{:x} = ", ENTRY + 8)),
        "{}",
        c.source
    );
}

#[test]
fn captures_a_memory_operand_with_one_load() {
    let c = assert_c(bytes::MEMORY_OPERAND_BELOW, |seed| {
        let mut machine = seeded_machine(seed);
        machine.set_register(Gpr::Rcx, DATA);
        machine
            .map_memory(
                DATA,
                (seed.wrapping_mul(7) % 23).to_le_bytes().to_vec(),
                false,
            )
            .unwrap();
        machine
    });
    // One declaration and one read.
    assert_eq!(c.source.matches("load_u32(").count(), 2, "{}", c.source);
    assert_eq!(c.source.matches("load_u32((").count(), 1, "{}", c.source);
    assert!(c.source.contains("cond_"), "{}", c.source);
}

#[test]
fn stores_a_predicate_through_the_byte_projection() {
    let c = assert_c(bytes::MEMORY_DESTINATION_LESS, |seed| {
        let mut machine = seeded_machine(seed);
        machine.set_register(Gpr::R8, DATA);
        machine.map_memory(DATA, vec![0xaa], true).unwrap();
        machine
    });
    assert!(c.source.contains("store_u8("), "{}", c.source);
}

#[test]
fn unsupported_flags_fall_back_with_a_named_reason() {
    let cases: [(&str, &[u8], &[Reason]); 6] = [
        ("parity", bytes::PARITY, &[Reason::Parity]),
        ("overflow", bytes::OVERFLOW, &[Reason::Condition]),
        ("sub sign", bytes::SUBTRACTION_SIGN, &[Reason::Condition]),
        ("update", bytes::UPDATE_EQUAL, &[Reason::NotComparison]),
        (
            "three-way",
            bytes::THREE_WAY,
            &[Reason::SharedFlags, Reason::SharedFlags],
        ),
        (
            "join",
            bytes::FLAGS_THROUGH_JOIN,
            &[Reason::FlagsNotDefined],
        ),
    ];
    for (name, code, reasons) in cases {
        let expected: Vec<_> = reasons.iter().map(|&reason| Err(reason)).collect();
        assert_eq!(plans(code), expected, "{name}");
        for reason in reasons {
            assert!(!reason.to_string().is_empty());
        }
        assert_evidence(code);
    }
}

#[test]
fn native_scalar_flags_and_integer_carry_masks() {
    assert_eq!(plans(bytes::FLOAT_ORDERED), [Err(Reason::FloatingPoint)]);
    let (_, scalar) = render(bytes::FLOAT_ORDERED, Renderer::C);
    assert_eq!(scalar.dialect, Some(Dialect::C), "{}", scalar.source);
    assert!(scalar.source.contains("aletheia_ucomiss("));
    assert!(scalar.source.contains("(scalar_compare_flags & 2u) == 0u"));
    // This mask uses the carry chain without a SETcc or CMOVcc.
    assert!(plans(bytes::SBB_MASK).is_empty());
    assert_c(bytes::SBB_MASK, seeded_machine);
}

#[test]
fn every_admitted_form_has_a_plan() {
    for (code, plan) in [
        (bytes::MOVZX_LESS, Plan::Direct),
        (bytes::TEST_SIGN, Plan::Direct),
        (bytes::HIGH_BYTE_GREATER, Plan::Direct),
        (bytes::MEMORY_DESTINATION_LESS, Plan::Direct),
        (bytes::CLOBBERED_LESS, Plan::Captured),
        (bytes::MEMORY_OPERAND_BELOW, Plan::Captured),
        (bytes::PARTIAL_WRITE_IN_GAP, Plan::Captured),
    ] {
        assert_eq!(plans(code), [Ok(plan)]);
    }
}

#[test]
fn a_byte_write_admits_a_dead_entry_accumulator() {
    assert_eq!(plans(bytes::ENTRY_ACCUMULATOR_LESS), [Ok(Plan::Direct)]);
    let report = assert_c(bytes::ENTRY_ACCUMULATOR_LESS, seeded_machine);
    assert_eq!(report.ast.unwrap().signature.parameters.len(), 2);
    let report = assert_c(bytes::ENTRY_ACCUMULATOR_STORE, |seed| {
        let mut machine = seeded_machine(seed);
        machine.set_register(Gpr::R8, DATA);
        machine.map_memory(DATA, vec![0xaa], true).unwrap();
        machine
    });
    assert!(report.source.contains("store_u8("));
}

#[test]
fn a_byte_write_with_a_live_entry_accumulator_falls_back() {
    assert_evidence(bytes::LIVE_ENTRY_ACCUMULATOR);
    assert_evidence(bytes::ENTRY_ACCUMULATOR_BYPASS);
}
