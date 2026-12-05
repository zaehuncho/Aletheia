use super::{Plan, Reason, classify};
use crate::cancellation::Cancellation;
use crate::decompile::native::register_name;
use crate::decompile::native::tests::{ReplayEnd, assert_seeded_execution, seeded_machine};
use crate::decompile::render::{Dialect, TokenKind};
use crate::decompile::{CRefusal, DecompiledFunction, Renderer, ast};
use crate::disasm;
use crate::ir::evaluate::Machine;
use crate::ir::liveness::RegSet;
use crate::ir::{Function, Gpr, Operation, Register, RegisterPart, ScalarLocation};

#[path = "../../../../../tests/ast_scalar/bytes.rs"]
mod bytes;

const ENTRY: u64 = 0x1_4000_1000;
const DESTINATION: u64 = 0x1_0000;
const SOURCE: u64 = 0x2_0000;
const SECOND: u64 = 0x3_0000;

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

fn render(code: &[u8], renderer: Renderer) -> (Function, DecompiledFunction, Option<CRefusal>) {
    let (ir, decoded) = lift(code);
    let (frame, stack) = crate::ir::frame::recover(&ir, Ok(None), Cancellation::NEVER).unwrap();
    let (view, refusal) = crate::decompile::native::render_with_imports(
        "func_1000",
        &ir,
        (&frame, &stack),
        &decoded,
        None,
        (&Default::default(), Some(renderer), None),
        Cancellation::NEVER,
    )
    .unwrap();
    (ir, view, refusal)
}

fn plans(code: &[u8]) -> Result<Vec<Plan>, (u64, Reason)> {
    let (ir, _) = lift(code);
    classify(&ir, Cancellation::NEVER)
        .unwrap()
        .expect("the function has scalar moves")
        .map(|plans| plans.into_values().collect())
}

fn machine_identifier(name: &str) -> bool {
    if matches!(
        name,
        "flags" | "eflags" | "rflags" | "rip" | "eip" | "mxcsr"
    ) {
        return true;
    }
    if ["xmm", "ymm", "zmm"].iter().any(|prefix| {
        name.strip_prefix(prefix)
            .is_some_and(|n| n.parse::<u8>().is_ok())
    }) {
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

/// Memory at three pointer arguments, with bytes that depend on the seed.
fn memory_machine(seed: u32) -> Machine {
    let mut machine = seeded_machine(seed);
    for (index, (register, base)) in [
        (Gpr::Rcx, DESTINATION),
        (Gpr::Rdx, SOURCE),
        (Gpr::R8, SECOND),
    ]
    .into_iter()
    .enumerate()
    {
        machine.set_register(register, base);
        let bytes = (0..32u32)
            .map(|at| {
                (seed.wrapping_mul(0x9e37_79b9) >> (at % 24)) as u8 ^ (at as u8) ^ index as u8
            })
            .collect();
        machine.map_memory(base, bytes, true).unwrap();
    }
    machine
}

/// Admitted C with a valid AST, a source line for every scalar move, no
/// machine names, one hook call per memory access, and the same AST and IR
/// results (memory writes included) on 64 seeded inputs.
#[track_caller]
fn assert_c(code: &[u8]) -> DecompiledFunction {
    let (ir, c, refusal) = render(code, Renderer::C);
    assert_eq!(refusal, None, "{}", c.source);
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
    let mut loads = 0;
    let mut stores = 0;
    for instruction in &ir.instructions {
        let va = instruction.source.va;
        let (load, store) = match instruction.operation {
            Operation::ScalarMove {
                destination: ScalarLocation::Memory { .. },
                width,
                ..
            } => (None, Some(width)),
            Operation::ScalarMove {
                source: ScalarLocation::Memory { .. },
                width,
                ..
            }
            | Operation::LoadAvxScalar { width, .. } => (Some(width), None),
            Operation::ScalarMove { .. } | Operation::MergeAvxScalar { .. } => (None, None),
            _ => continue,
        };
        // Each scalar move has its own line, and a memory access its hook.
        let line = c
            .source_locations
            .iter()
            .find(|location| location.address == va)
            .map(|location| c.source.lines().nth(location.line - 1).unwrap())
            .unwrap_or_else(|| panic!("no source line for {va:#x}\n{}", c.source));
        if let Some(width) = load {
            loads += 1;
            let bits = width.width().bits();
            assert!(line.contains(&format!("= load_u{bits}(")), "{line}");
        }
        if let Some(width) = store {
            stores += 1;
            let bits = width.width().bits();
            assert!(line.contains(&format!("store_u{bits}(")), "{line}");
        }
    }
    assert_eq!(c.source.matches(" = load_u").count(), loads, "{}", c.source);
    assert_eq!(
        c.source.matches("    store_u").count(),
        stores,
        "{}",
        c.source
    );
    assert_seeded_execution(&ir, &c, memory_machine, |_| ReplayEnd::Return);
    println!("{}", c.source);
    c
}

#[track_caller]
fn assert_refused(code: &[u8], address: u64, reason: Reason) {
    let (_, c, refusal) = render(code, Renderer::C);
    let (_, evidence, _) = render(code, Renderer::Ast);
    assert_eq!(c.dialect, Some(Dialect::Evidence), "{}", c.source);
    assert_eq!(c.source, evidence.source);
    assert_eq!(refusal, Some(CRefusal::ScalarMove { address, reason }));
    assert!(!refusal.unwrap().to_string().is_empty());
    assert!(
        c.warnings
            .iter()
            .any(|warning| warning.contains("current C renderer")),
        "{:?}",
        c.warnings
    );
}

#[test]
fn renders_legacy_copies_as_integer_bit_carriers() {
    let c = assert_c(bytes::LEGACY_COPY_32);
    assert!(
        c.source.contains(&format!("uint32_t lane_{ENTRY:x};")),
        "{}",
        c.source
    );
    assert!(
        c.source.contains(&format!("(uint32_t)(lane_{ENTRY:x})")),
        "{}",
        c.source
    );
    let c = assert_c(bytes::LEGACY_COPY_64);
    assert!(
        c.source.contains(&format!("uint64_t lane_{ENTRY:x};")),
        "{}",
        c.source
    );
    assert!(c.source.contains("store_u64("), "{}", c.source);
    assert!(!c.source.contains("float") && !c.source.contains("double"));
}

#[test]
fn renders_legacy_register_moves_and_unaligned_offsets() {
    let c = assert_c(bytes::LEGACY_REGISTER_32);
    assert!(
        c.source
            .contains(&format!("lane_{:x} = lane_{ENTRY:x};", ENTRY + 5)),
        "{}",
        c.source
    );
    assert!(c.source.contains("0x3ULL"), "{}", c.source);
    assert_c(bytes::LEGACY_REGISTER_64);
    // Two loads before two stores, in order.
    let c = assert_c(bytes::LEGACY_SWAP_32);
    let first_store = c.source.find("store_u32((").unwrap();
    assert!(
        c.source.rfind(" = load_u32(").unwrap() < first_store,
        "{}",
        c.source
    );
}

#[test]
fn renders_vex_loads_stores_and_merges() {
    assert_c(bytes::VEX_COPY_32);
    assert_c(bytes::VEX_COPY_64);
    let c = assert_c(bytes::VEX_MERGE_32);
    let tree = c.ast.as_ref().unwrap();
    // vzeroupper clears bits that no accepted operation reads.
    assert!(
        tree.elided.iter().any(|entry| entry.va == ENTRY + 12
            && entry.reason == ast::ElisionReason::DeadRegister),
        "{:?}",
        tree.elided
    );
    assert_c(bytes::VEX_MERGE_64);
    let c = assert_c(bytes::MIXED_FORMS_32);
    assert_eq!(c.source.matches("store_u32((").count(), 2, "{}", c.source);
}

#[test]
fn every_admitted_form_has_a_plan() {
    use crate::ir::ScalarWidth::{W32, W64};
    assert_eq!(
        plans(bytes::LEGACY_COPY_32),
        Ok(vec![
            Plan::Load { width: W32 },
            Plan::Store { source: ENTRY }
        ])
    );
    assert_eq!(
        plans(bytes::LEGACY_REGISTER_64),
        Ok(vec![
            Plan::Load { width: W64 },
            Plan::Copy {
                source: ENTRY,
                width: W64
            },
            Plan::Store { source: ENTRY + 5 },
        ])
    );
    assert_eq!(
        plans(bytes::VEX_MERGE_32),
        Ok(vec![
            Plan::Load { width: W32 },
            Plan::Copy {
                source: ENTRY,
                width: W32
            },
            Plan::Store { source: ENTRY + 4 },
            Plan::ZeroUpper,
        ])
    );
    // A function without the slice's operations is not classified.
    let (ir, _) = lift(&[0x31, 0xc0, 0xc3]);
    assert!(classify(&ir, Cancellation::NEVER).unwrap().is_none());
}

#[test]
fn unsupported_lanes_fall_back_with_a_named_reason() {
    let cases: [(&str, &[u8], u64, Reason); 9] = [
        (
            "upper lane after a load",
            bytes::UPPER_AFTER_LOAD,
            ENTRY + 4,
            Reason::UpperLaneObserved,
        ),
        (
            "unknown upper YMM lanes by a vector store",
            bytes::UNKNOWN_YMM_BY_VECTOR_STORE,
            ENTRY + 4,
            Reason::UpperLaneObserved,
        ),
        (
            "64-bit value read at 32 bits",
            bytes::MIXED_WIDTH_NARROW,
            ENTRY + 4,
            Reason::MixedWidth,
        ),
        (
            "kept upper lane read at 64 bits",
            bytes::MIXED_WIDTH_KEPT_UPPER,
            ENTRY + 13,
            Reason::MixedWidth,
        ),
        (
            "entry lane",
            bytes::UNBOUND_LANE,
            ENTRY,
            Reason::UndefinedSource,
        ),
        (
            "nonvolatile write",
            bytes::NONVOLATILE_WRITE,
            ENTRY,
            Reason::NonvolatileWrite,
        ),
        ("call", bytes::CALL_BETWEEN, ENTRY + 7, Reason::Call),
        (
            "branch",
            bytes::BRANCH_AROUND,
            ENTRY + 7,
            Reason::ControlFlow,
        ),
        (
            "stack spill",
            bytes::STACK_SPILL,
            ENTRY + 4,
            Reason::StackEscape,
        ),
    ];
    for (name, code, address, reason) in cases {
        assert_eq!(plans(code), Err((address, reason)), "{name}");
        if reason == Reason::Call {
            // The store goes through rcx after the call. An unproved call's
            // volatile results may address the frame, so the frame is
            // partial before the scalar plan is consulted.
            assert_eq!(
                render(code, Renderer::C).2,
                Some(CRefusal::PartialFrame),
                "{name}"
            );
        } else {
            assert_refused(code, address, reason);
        }
    }
}

#[test]
fn other_xmm_operations_keep_the_generic_refusal() {
    // Legacy scalar arithmetic has an independent FP effect. Its operands
    // are outside the argument lanes, so the generic check reports its VA.
    let code = [
        0xf3, 0x0f, 0x58, 0xe5, // addss xmm4, xmm5
        0xf3, 0x0f, 0x10, 0x02, // movss xmm0, dword ptr [rdx]
        0xf3, 0x0f, 0x11, 0x01, // movss dword ptr [rcx], xmm0
        0x31, 0xc0, 0xc3,
    ];
    let (ir, _) = lift(&code);
    assert!(classify(&ir, Cancellation::NEVER).unwrap().is_none());
    let (_, c, refusal) = render(&code, Renderer::C);
    assert_eq!(c.dialect, Some(Dialect::Evidence), "{}", c.source);
    assert_eq!(
        refusal,
        Some(CRefusal::UnsupportedInstruction { address: ENTRY })
    );
}

#[test]
fn the_packed_projection_proves_typed_scalar_parameters_and_results() {
    assert!(plans(bytes::SCALAR_RETURN).is_ok());
    assert_eq!(
        plans(bytes::UNDEFINED_SOURCE),
        Err((ENTRY, Reason::UndefinedSource))
    );
    for (code, hook) in [
        (bytes::SCALAR_RETURN, "aletheia_f32_from_bits"),
        (bytes::UNDEFINED_SOURCE, "aletheia_f32_to_bits"),
    ] {
        let (_, c, refusal) = render(code, Renderer::C);
        assert_eq!(c.dialect, Some(Dialect::C), "{}", c.source);
        assert_eq!(refusal, None);
        assert!(c.source.contains(hook), "{}", c.source);
    }
}

#[test]
fn admits_only_encodable_operands() {
    use crate::ir::{Address, AddressWidth, Xmm};
    let address = Address {
        width: AddressWidth::W64,
        base: Some(Gpr::Rcx),
        index: None,
        scale: 1,
        displacement: 0,
    };
    let memory = ScalarLocation::Memory { address };
    let register = |register| ScalarLocation::Xmm { register };
    let scalar = |destination, source| Operation::ScalarMove {
        destination,
        source,
        width: crate::ir::ScalarWidth::W32,
    };
    assert!(super::admits(&scalar(register(Xmm::Xmm0), memory)));
    assert!(super::admits(&scalar(memory, register(Xmm::Xmm15))));
    assert!(!super::admits(&scalar(memory, memory)));
    assert!(!super::admits(&scalar(register(Xmm::Xmm16), memory)));
    let scaled = ScalarLocation::Memory {
        address: Address {
            scale: 3,
            ..address
        },
    };
    assert!(!super::admits(&scalar(register(Xmm::Xmm0), scaled)));
    assert!(!super::admits(&Operation::Nop));
}

#[test]
fn hostile_functions_do_not_panic() {
    // Every prefix of every fixture, including ones that end mid-function.
    for code in [
        bytes::LEGACY_SWAP_32,
        bytes::MIXED_FORMS_32,
        bytes::VEX_MERGE_64,
        bytes::STACK_SPILL,
        bytes::CALL_BETWEEN,
    ] {
        for end in 1..=code.len() {
            let (ir, _) = lift(&code[..end]);
            let _ = classify(&ir, Cancellation::NEVER).unwrap();
            let _ = render(&code[..end], Renderer::C);
        }
    }
}
