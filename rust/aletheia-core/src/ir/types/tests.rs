use super::*;
use crate::disasm::disassemble_linear;
use crate::ir::{self, Location, Operation, Register, RegisterPart, Value, Width};

const IMAGE: u64 = 0x0001_4000_0000;
const BASE: u64 = IMAGE + 0x1000;
const CANCEL: Cancellation<'static> = Cancellation::NEVER;

fn from_bytes(bytes: &[u8]) -> ir::Function {
    ir::lift_function(
        Some(IMAGE),
        BASE,
        &disassemble_linear(bytes, BASE, 64),
        vec![],
        CANCEL,
    )
    .unwrap()
}

fn synthetic(operations: Vec<Operation>) -> ir::Function {
    let mut function = from_bytes(&vec![0x90; operations.len()]);
    for (instruction, operation) in function.instructions.iter_mut().zip(operations) {
        instruction.operation = operation;
    }
    function
}

fn frame(function: &ir::Function) -> frame::Analysis {
    frame::recover(function, Ok(None), CANCEL).unwrap().0
}

fn report(function: &ir::Function) -> FactReport {
    facts(function, &frame(function), CANCEL)
}

fn argument(position: u8) -> Subject {
    VarAnchor::Argument { position }.into()
}

fn register(gpr: Gpr, part: RegisterPart) -> Location {
    Location::Register {
        register: Register { parent: gpr, part },
    }
}

fn has_shape(
    report: &FactReport,
    subject: Subject,
    kind: ScalarKind,
    bits: u16,
    strength: Strength,
) -> bool {
    report.facts.iter().any(|fact| {
        fact.subject == subject
            && fact.kind
                == FactKind::Shape {
                    shape: Shape::Scalar {
                        value: Scalar { kind, bits },
                    },
                    strength,
                }
    })
}

#[test]
fn copies_propagate_equal_width_and_keep_truncation_and_extensions_distinct() {
    let function = from_bytes(&[
        0x89, 0xca, // mov edx,ecx
        0x89, 0xd0, // mov eax,edx
        0xd1, 0xf8, // sar eax,1
        0x41, 0x0f, 0xbe, 0xc8, // movsx ecx,r8b
        0x41, 0x0f, 0xb7, 0xc9, // movzx ecx,r9w
        0xc3,
    ]);
    let facts = report(&function);
    assert!(has_shape(
        &facts,
        argument(1),
        ScalarKind::Signed,
        32,
        Strength::Observed
    ));
    assert!(has_shape(
        &facts,
        argument(3),
        ScalarKind::Signed,
        8,
        Strength::Observed
    ));
    assert!(has_shape(
        &facts,
        argument(4),
        ScalarKind::Unsigned,
        16,
        Strength::Weak
    ));
    assert!(
        facts
            .facts
            .iter()
            .any(|fact| matches!(fact.evidence, Evidence::Copy { .. }))
    );

    let function = synthetic(vec![
        Operation::Move {
            destination: register(Gpr::Rax, RegisterPart::Low16),
            source: Value::Read {
                location: register(Gpr::Rcx, RegisterPart::Low32),
            },
            extend: ir::Extend::None,
        },
        Operation::Return { stack_adjust: 0 },
    ]);
    assert!(report(&function).facts.iter().any(|fact| fact.kind
        == FactKind::Truncate {
            from: argument(1),
            from_bits: 32,
            to_bits: 16,
        }));
}

#[test]
fn phi_inputs_keep_their_individual_predecessors() {
    let function = from_bytes(&[
        0x85, 0xc9, // test ecx,ecx
        0x74, 0x04, // je taken
        0x89, 0xd0, // mov eax,edx
        0xeb, 0x03, // jmp join
        0x44, 0x89, 0xc0, // taken: mov eax,r8d
        0xd1, 0xf8, // join: sar eax,1
        0xc3,
    ]);
    let facts = report(&function);
    let phi = Subject::Phi {
        register: Gpr::Rax,
        source: function.instructions[5].source,
    };
    let inputs: Vec<_> = facts
        .facts
        .iter()
        .filter(|fact| {
            fact.subject == phi
                && matches!(
                    fact.kind,
                    FactKind::PhiInput {
                        predecessor: Some(_),
                        ..
                    }
                )
        })
        .collect();
    assert_eq!(inputs.len(), 2);
    assert!(has_shape(
        &facts,
        phi,
        ScalarKind::Signed,
        32,
        Strength::Observed
    ));
    assert!(!has_shape(
        &facts,
        argument(2),
        ScalarKind::Signed,
        32,
        Strength::Observed
    ));
}

#[test]
fn indexed_fields_and_pointer_arithmetic_do_not_create_integer_compare_facts() {
    let function = from_bytes(&[
        0x8b, 0x44, 0x91, 0x08, // mov eax,[rcx+rdx*4+8]
        0x48, 0x8d, 0x49, 0x10, // lea rcx,[rcx+16]
        0x48, 0x83, 0xc1, 0x08, // add rcx,8
        0x48, 0x83, 0xf9, 0x20, // cmp rcx,32
        0x0f, 0x92, 0xc0, // setb al
        0xc3,
    ]);
    let facts = report(&function);
    assert!(facts.facts.iter().any(|fact| fact.subject == argument(1)
        && matches!(
            fact.kind,
            FactKind::Field {
                displacement: 8,
                index_scale: Some(4),
                access: frame::AccessKind::Read,
                ..
            }
        )));
    assert!(facts.facts.iter().any(|fact| fact.subject == argument(2)
        && fact.kind == FactKind::ArrayIndex { scale: 4, bits: 64 }));
    assert!(facts.facts.iter().any(|fact| fact.kind
        == FactKind::InteriorPointer {
            base: argument(1),
            displacement: 16
        }));
    assert!(
        facts
            .facts
            .iter()
            .any(|fact| matches!(fact.kind, FactKind::PointerArithmetic { .. }))
    );
    assert!(!facts.facts.iter().any(|fact| matches!(
        fact.evidence,
        Evidence::Op {
            rule: Rule::Compare,
            ..
        }
    )));
}

#[test]
fn branch_cmov_and_setcc_use_the_reaching_integer_comparison() {
    let function = from_bytes(&[
        0x39, 0xd1, // cmp ecx,edx
        0x7c, 0x00, // jl next
        0x0f, 0x42, 0xca, // cmovb ecx,edx
        0x0f, 0x9c, 0xc0, // setl al
        0xc3,
    ]);
    let facts = report(&function);
    for position in [1, 2] {
        assert!(has_shape(
            &facts,
            argument(position),
            ScalarKind::Signed,
            32,
            Strength::Observed
        ));
        assert!(has_shape(
            &facts,
            argument(position),
            ScalarKind::Unsigned,
            32,
            Strength::Observed
        ));
    }
    assert!(facts.facts.iter().any(|fact| matches!(fact.evidence, Evidence::Op { source, rule: Rule::Compare } if source.va == BASE)));
}

#[test]
fn stack_addresses_and_typed_accesses_use_entry_offsets() {
    let function = from_bytes(&[
        0x48, 0x83, 0xec, 0x18, // sub rsp,24
        0x48, 0x8d, 0x44, 0x24, 0x04, // lea rax,[rsp+4]
        0xf3, 0x0f, 0x11, 0x04, 0x24, // movss [rsp],xmm0
        0xf3, 0x0f, 0x10, 0x04, 0x24, // movss xmm0,[rsp]
        0x48, 0x83, 0xc4, 0x18, // add rsp,24
        0xc3,
    ]);
    let facts = report(&function);
    let object = VarAnchor::Stack {
        entry_offset: -20,
        width_bits: 0,
    }
    .into();
    let local = VarAnchor::Stack {
        entry_offset: -24,
        width_bits: 32,
    }
    .into();
    assert!(
        facts
            .facts
            .iter()
            .any(|fact| fact.kind == FactKind::AddressOf { target: object })
    );
    assert!(has_shape(
        &facts,
        local,
        ScalarKind::Float,
        32,
        Strength::Observed
    ));
    assert!(has_shape(
        &facts,
        argument(1),
        ScalarKind::Float,
        32,
        Strength::Observed
    ));
    assert!(has_shape(
        &facts,
        Subject::Return,
        ScalarKind::Float,
        32,
        Strength::Observed
    ));
}

#[test]
fn only_full_product_division_and_right_shift_give_integer_sign_evidence() {
    for (opcode, kind, rule) in [
        (0xe9, ScalarKind::Signed, Rule::Multiply),   // imul ecx
        (0xe1, ScalarKind::Unsigned, Rule::Multiply), // mul ecx
        (0xf9, ScalarKind::Signed, Rule::Divide),     // idiv ecx
        (0xf1, ScalarKind::Unsigned, Rule::Divide),   // div ecx
    ] {
        let facts = report(&from_bytes(&[0xf7, opcode, 0xc3]));
        assert!(has_shape(&facts, argument(1), kind, 32, Strength::Observed));
        assert!(facts.facts.iter().any(
            |fact| matches!(fact.evidence, Evidence::Op { rule: found, .. } if found == rule)
        ));
    }
    let facts = report(&from_bytes(&[0xd1, 0xe9, 0xc3])); // shr ecx,1
    assert!(has_shape(
        &facts,
        argument(1),
        ScalarKind::Unsigned,
        32,
        Strength::Observed
    ));
    let facts = report(&from_bytes(&[0x0f, 0xaf, 0xc1, 0xc3])); // imul eax,ecx
    assert!(!has_shape(
        &facts,
        argument(1),
        ScalarKind::Signed,
        32,
        Strength::Observed
    ));
}

#[test]
fn integer_and_float_conversions_type_both_operands() {
    use ir::{EmbeddedRounding, FloatToIntegerRounding, ScalarLocation, ScalarWidth};
    let register = Register {
        parent: Gpr::Rax,
        part: RegisterPart::Full64,
    };
    let xmm = ScalarLocation::Xmm {
        register: Xmm::Xmm0,
    };
    let function = synthetic(vec![
        Operation::SignedToScalar {
            destination: Xmm::Xmm0,
            source: self::register(Gpr::Rcx, RegisterPart::Low32),
            width: ScalarWidth::W64,
        },
        Operation::UnsignedToScalar {
            destination: Xmm::Xmm0,
            merge: Xmm::Xmm0,
            source: self::register(Gpr::Rdx, RegisterPart::Full64),
            width: ScalarWidth::W32,
            rounding: Some(EmbeddedRounding::NearestEven),
        },
        Operation::ScalarToSigned {
            destination: register,
            source: xmm,
            width: ScalarWidth::W32,
            truncate: true,
        },
        Operation::ScalarToUnsigned {
            destination: register,
            source: xmm,
            width: ScalarWidth::W64,
            rounding: FloatToIntegerRounding::Truncate {
                suppress_exceptions: false,
            },
        },
        Operation::ConvertScalar {
            destination: Xmm::Xmm0,
            source: xmm,
            from: ScalarWidth::W64,
            to: ScalarWidth::W32,
            merge: None,
        },
        Operation::Return { stack_adjust: 0 },
    ]);
    let facts = report(&function);
    assert!(has_shape(
        &facts,
        argument(1),
        ScalarKind::Signed,
        32,
        Strength::Observed
    ));
    assert!(has_shape(
        &facts,
        argument(2),
        ScalarKind::Unsigned,
        64,
        Strength::Observed
    ));
    for (index, kind) in [(2, ScalarKind::Signed), (3, ScalarKind::Unsigned)] {
        let subject = VarAnchor::Register {
            gpr: Gpr::Rax,
            first_def_rva: 0x1000 + index,
        }
        .into();
        assert!(has_shape(&facts, subject, kind, 64, Strength::Observed));
    }
    let source = function.instructions[4].source;
    assert!(has_shape(
        &facts,
        Subject::VectorLane {
            register: Xmm::Xmm0,
            source,
            written: false
        },
        ScalarKind::Float,
        64,
        Strength::Observed
    ));
    assert!(has_shape(
        &facts,
        Subject::VectorLane {
            register: Xmm::Xmm0,
            source,
            written: true
        },
        ScalarKind::Float,
        32,
        Strength::Observed
    ));
}

#[test]
fn packed_conversion_and_vector_memory_keep_element_widths_and_access_directions() {
    let function = from_bytes(&[
        0xc5, 0xfe, 0x6f, 0x01, // vmovdqu ymm0,[rcx]
        0xc5, 0xfe, 0x7f, 0x41, 0x20, // vmovdqu [rcx+32],ymm0
        0xc5, 0xfc, 0x58, 0x41, 0x40, // vaddps ymm0,ymm0,[rcx+64]
        0xc5, 0xfc, 0x5b, 0x41, 0x60, // vcvtdq2ps ymm0,[rcx+96]
        0xc3,
    ]);
    let facts = report(&function);
    for (displacement, kind, bits, lanes, access) in [
        (0, ScalarKind::Bits, 256, None, frame::AccessKind::Read),
        (32, ScalarKind::Bits, 256, None, frame::AccessKind::Write),
        (64, ScalarKind::Float, 32, Some(8), frame::AccessKind::Read),
        (96, ScalarKind::Signed, 32, Some(8), frame::AccessKind::Read),
    ] {
        let value = Scalar { kind, bits };
        let shape = lanes.map_or(Shape::Scalar { value }, |lanes| Shape::Array {
            element: value,
            lanes,
        });
        assert!(
            facts.facts.iter().any(|fact| fact.subject == argument(1)
                && fact.kind
                    == FactKind::Field {
                        displacement,
                        shape,
                        strength: Strength::Observed,
                        access,
                        index_scale: None,
                    }),
            "missing field at {displacement}: {facts:?}"
        );
    }
}

#[test]
fn layouts_keep_gaps_and_overlap_and_calls_and_returns_keep_provenance() {
    let function = synthetic(vec![
        Operation::Move {
            destination: register(Gpr::Rax, RegisterPart::Low32),
            source: Value::Immediate {
                width: Width::W32,
                bits: 1,
            },
            extend: ir::Extend::None,
        },
        Operation::Return { stack_adjust: 0 },
    ]);
    let source = function.instructions[0].source;
    let mut frame = frame(&function);
    frame.argument_layouts.push(frame::ArgumentLayout {
        position: 1,
        minimum_size: 8,
        regions: vec![
            frame::LayoutRegion {
                offset: 0,
                size: 4,
                evidence: frame::RegionEvidence::Unobserved,
            },
            frame::LayoutRegion {
                offset: 4,
                size: 4,
                evidence: frame::RegionEvidence::Overlap { accesses: vec![] },
            },
        ],
    });
    frame.call_sites.push(ir::calls::CallSite {
        source,
        target_va: BASE + 0x80,
        target_rva: 0x1080,
        tail: false,
        arguments: vec![ir::calls::Argument {
            position: 1,
            register: Register {
                parent: Gpr::Rcx,
                part: RegisterPart::Low32,
            },
            value: ir::calls::ValueOrigin::Constant {
                bits: 4,
                definition: source,
            },
            callee_uses: vec![],
            minimum_object_size: None,
            relocatable_pointer: false,
            writes_before_read: false,
            nul_terminated_unit: None,
        }],
        scalar_arguments: vec![],
        stack_arguments: vec![],
        observed_result: None,
        projected_result: None,
        byte_length_argument: None,
        byte_result: None,
        observed_scalar_result: None,
        closed_integer_leaf: false,
        closed_integer_summary: false,
        reads_incoming_volatile: false,
        pointer_memory: None,
        tagged_output: None,
        byte_fill: None,
        image_memory: None,
    });
    let facts = super::facts(&function, &frame, CANCEL);
    assert!(facts.facts.iter().any(|fact| fact.kind
        == FactKind::LayoutRegion {
            offset: 0,
            bytes: 4,
            region: RegionKind::Unobserved
        }));
    assert!(facts.facts.iter().any(|fact| fact.kind
        == FactKind::LayoutRegion {
            offset: 4,
            bytes: 4,
            region: RegionKind::Overlap
        }));
    assert!(
        facts
            .facts
            .iter()
            .any(|fact| fact.subject == Subject::Return
                && matches!(fact.kind, FactKind::ReturnValue { .. }))
    );
    assert!(facts.facts.iter().any(|fact| fact.kind
        == FactKind::CallArgument {
            position: 1,
            bits: 32,
            definition: Some(source)
        }
        && fact.evidence
            == Evidence::CallSite {
                site: source,
                callee_rva: 0x1080
            }));
}

#[test]
fn overlapping_stack_writes_break_the_copy_chain() {
    let function = from_bytes(&[
        0x48, 0x83, 0xec, 0x18, // sub rsp,24
        0x48, 0x89, 0x0c, 0x24, // mov [rsp],rcx
        0x89, 0x54, 0x24, 0x04, // mov [rsp+4],edx
        0x48, 0x8b, 0x04, 0x24, // mov rax,[rsp]
        0x48, 0xd1, 0xf8, // sar rax,1
        0x48, 0x83, 0xc4, 0x18, // add rsp,24
        0xc3,
    ]);
    let frame = frame(&function);
    assert!(
        frame
            .stack_slots
            .iter()
            .any(|slot| slot.entry_offset == -24 && slot.bytes() == Some(8))
    );
    assert!(
        frame
            .stack_slots
            .iter()
            .any(|slot| slot.entry_offset == -20 && slot.bytes() == Some(4))
    );
    let report = facts(&function, &frame, CANCEL);
    assert!(!has_shape(
        &report,
        argument(1),
        ScalarKind::Signed,
        64,
        Strength::Observed
    ));
}

#[test]
fn vector_comparison_and_fma_distinguish_source_lanes_masks_and_broadcast() {
    use ir::{
        Address, AddressWidth, FloatPredicate, FmaOperator, FmaOrder, PackedLocation, ScalarWidth,
        VectorWidth,
    };
    let memory = |displacement| PackedLocation::Memory {
        address: Address {
            width: AddressWidth::W64,
            base: Some(Gpr::Rcx),
            index: None,
            scale: 1,
            displacement,
        },
    };
    let function = synthetic(vec![
        Operation::FusedMultiplyAdd {
            destination: Xmm::Xmm0,
            second: Xmm::Xmm1,
            third: memory(0),
            order: FmaOrder::Order132,
            operator: FmaOperator::MultiplyAdd,
            element_width: ScalarWidth::W64,
            vector_width: Some(VectorWidth::W256),
        },
        Operation::FloatMaskCompare {
            destination: Xmm::Xmm0,
            lhs: Xmm::Xmm0,
            rhs: memory(32),
            predicate: FloatPredicate::EqOq,
            element_width: ScalarWidth::W32,
            vector_width: Some(VectorWidth::W128),
            vex: true,
        },
        Operation::EvexFusedMultiplyAdd {
            destination: Xmm::Xmm0,
            second: Xmm::Xmm1,
            third: memory(48),
            order: FmaOrder::Order132,
            operator: FmaOperator::MultiplyAdd,
            element_width: ScalarWidth::W32,
            lanes: 16,
            mask: None,
            broadcast: true,
            rounding: None,
        },
        Operation::Return { stack_adjust: 0 },
    ]);
    let facts = report(&function);
    for (displacement, bits, lanes) in [(0, 64, Some(4)), (32, 32, Some(4)), (48, 32, None)] {
        let value = Scalar {
            kind: ScalarKind::Float,
            bits,
        };
        let shape = lanes.map_or(Shape::Scalar { value }, |lanes| Shape::Array {
            element: value,
            lanes,
        });
        assert!(facts.facts.iter().any(|fact| fact.subject == argument(1)
            && fact.kind
                == FactKind::Field {
                    displacement,
                    shape,
                    strength: Strength::Observed,
                    access: frame::AccessKind::Read,
                    index_scale: None,
                }));
    }
    let mask = Subject::VectorLane {
        register: Xmm::Xmm0,
        source: function.instructions[1].source,
        written: true,
    };
    assert!(has_shape(
        &facts,
        mask,
        ScalarKind::Bits,
        128,
        Strength::Observed
    ));
}

#[test]
fn unknown_flow_cancellation_and_subject_budget_are_explicit() {
    let clean = from_bytes(&[0xc3]);
    let frame = frame(&clean);
    let cancelled = facts(&clean, &frame, Cancellation::new(&|| true));
    assert!(cancelled.partial && cancelled.facts.is_empty() && !cancelled.budget_exhausted);
    let unsupported = synthetic(vec![Operation::Unknown {
        mnemonic: "unknown".into(),
        direct_target: None,
    }]);
    assert!(facts(&unsupported, &frame, CANCEL).partial);

    struct ManySubjects;
    impl FactSource for ManySubjects {
        fn collect(
            &self,
            collector: &mut FactCollector<'_>,
            _cancel: Cancellation<'_>,
        ) -> Result<(), Cancelled> {
            for va in 0..=MAX_SUBJECTS as u64 {
                collector.record(Fact {
                    subject: Subject::UnmappedMemory { va },
                    kind: FactKind::ArrayIndex { scale: 1, bits: 64 },
                    evidence: Evidence::Frame { source: None },
                });
            }
            Ok(())
        }
    }
    let bounded = facts(&ManySubjects, &frame, CANCEL);
    assert!(bounded.partial && bounded.budget_exhausted);
    assert_eq!(bounded.facts.len(), MAX_SUBJECTS);
}

#[test]
fn half_conversions_use_actual_memory_widths() {
    use ir::{
        Address, AddressWidth, F16Rounding, PackedHalfConversion, PackedLocation, VectorWidth,
    };
    let memory = |displacement| PackedLocation::Memory {
        address: Address {
            width: AddressWidth::W64,
            base: Some(Gpr::Rcx),
            index: None,
            scale: 1,
            displacement,
        },
    };
    let function = synthetic(vec![
        Operation::WidenF16 {
            destination: Xmm::Xmm0,
            source: memory(0),
            width: VectorWidth::W256,
        },
        Operation::NarrowF16 {
            destination: memory(16),
            source: Xmm::Xmm0,
            width: VectorWidth::W256,
            rounding: F16Rounding::NearestEven,
        },
        Operation::PackedHalfInteger {
            destination: Xmm::Xmm1,
            source: memory(32),
            conversion: PackedHalfConversion::ToHalf {
                integer_width: Width::W32,
                signed: false,
                rounding: None,
            },
            lanes: 8,
            mask: None,
            broadcast: true,
        },
        Operation::Return { stack_adjust: 0 },
    ]);
    let report = report(&function);
    let binary16 = Shape::Array {
        element: Scalar {
            kind: ScalarKind::Float,
            bits: 16,
        },
        lanes: 8,
    };
    let unsigned = Shape::Scalar {
        value: Scalar {
            kind: ScalarKind::Unsigned,
            bits: 32,
        },
    };
    for (displacement, shape, access) in [
        (0, binary16, frame::AccessKind::Read),
        (16, binary16, frame::AccessKind::Write),
        (32, unsigned, frame::AccessKind::Read),
    ] {
        assert!(report.facts.iter().any(|fact| fact.subject == argument(1)
            && fact.kind
                == FactKind::Field {
                    displacement,
                    shape,
                    strength: Strength::Observed,
                    access,
                    index_scale: None,
                }));
    }
}
