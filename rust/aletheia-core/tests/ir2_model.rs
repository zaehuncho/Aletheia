use aletheia_core::{
    arch::{AliasWrite, ArchId, RAM, RegisterRole, SpaceId},
    image::ByteOrder,
    ir::Source,
    ir2::{
        ClobberSet, ClobberSetId, ControlEffect, Coverage, Effects, Function, Inputs, InsnRecord,
        IntrinsicId, Issue, MemoryEffect, Op, Opcode, SCHEMA_VERSION, Semantics, SourceOrigin,
        Space, TargetKind, Var, validate,
    },
};
use std::{collections::HashSet, mem::size_of, ops::Range};

const ENTRY: u64 = 0xfedc_ba98_0000_1000;

fn insn(va: u64, ops: Range<u32>) -> InsnRecord {
    InsnRecord {
        source: Source {
            va,
            rva: Some(0x1000),
            byte_len: 2,
        },
        origin: SourceOrigin::Native,
        ops,
        semantics: Semantics::Exact,
        idiom: None,
    }
}

fn function(arch: ArchId, ops: Vec<Op>, insns: Vec<InsnRecord>) -> Function {
    Function {
        schema_version: SCHEMA_VERSION,
        arch,
        entry_va: ENTRY,
        insns,
        ops,
        coverage: Coverage {
            complete: true,
            unknown_instructions: 0,
        },
        warnings: vec![],
        effects: Effects::default(),
    }
}

fn rax() -> Var {
    Var::from_register(ArchId::X86_64.registers().by_name("rax").unwrap())
}

fn ret() -> Op {
    Op::new(Opcode::Return, None, [])
}

fn sample() -> Function {
    let t0 = Var::temp(0, 8);
    function(
        ArchId::X86_64,
        vec![
            Op::new(Opcode::Copy, Some(t0), [Var::constant(u64::MAX, 8)]),
            Op::new(Opcode::IntAdd, Some(rax()), [t0, Var::constant(1, 8)]),
            ret(),
        ],
        vec![insn(ENTRY, 0..2), insn(ENTRY + 2, 2..3)],
    )
}

#[test]
fn ir2_serde_preserves_full_width_addresses_and_variable_arity() {
    let mut ir = sample();
    ir.insns[0].origin = SourceOrigin::Bytecode {
        vm_id: "fixture".into(),
        offset: u64::MAX,
    };
    assert!(validate(&ir).is_empty());
    let json = serde_json::to_value(&ir).unwrap();
    assert_eq!(json["entry_va"].as_u64(), Some(ENTRY));
    assert_eq!(
        json["insns"][0]["origin"]["offset"].as_u64(),
        Some(u64::MAX)
    );
    assert_eq!(
        json["ops"][0]["inputs"][0]["offset"].as_u64(),
        Some(u64::MAX)
    );
    assert_eq!(json["ops"][1]["inputs"].as_array().unwrap().len(), 2);
    assert_eq!(json["ops"][2]["inputs"].as_array().unwrap().len(), 0);
    assert_eq!(serde_json::from_value::<Function>(json).unwrap(), ir);

    let too_many = [Var::constant(1, 1); 4];
    assert!(Inputs::try_from(too_many.as_slice()).is_err());
    assert!(serde_json::from_value::<Inputs>(serde_json::to_value(too_many).unwrap()).is_err());
    assert!(
        size_of::<Var>() <= 16,
        "Var uses {} bytes",
        size_of::<Var>()
    );
    assert!(size_of::<Op>() <= 72, "Op uses {} bytes", size_of::<Op>());
    println!(
        "Var occupies {} bytes and Op occupies {} bytes",
        size_of::<Var>(),
        size_of::<Op>()
    );
}

#[test]
fn rejects_bad_instruction_ownership_and_operand_shapes() {
    let mut ir = sample();
    ir.insns[0].ops = 1..2;
    let issues = validate(&ir);
    assert!(
        issues
            .iter()
            .any(|v| v.op == Some(0) && v.issue == Issue::MissingOpSource)
    );
    assert!(
        issues
            .iter()
            .any(|v| matches!(v.issue, Issue::UndefinedTemp { .. }))
    );

    let mut ir = sample();
    ir.insns[1].ops = 1..3;
    assert!(
        validate(&ir)
            .iter()
            .any(|v| v.instruction == Some(1) && v.issue == Issue::InvalidOpRange)
    );

    let mut ir = sample();
    ir.insns[0].source.byte_len = 0;
    ir.ops[0] = Op::new(Opcode::Copy, Some(Var::temp(0, 8)), [Var::constant(7, 4)]);
    ir.ops[2] = Op::new(Opcode::Return, None, [Var::constant(1, 8); 2]);
    let issues = validate(&ir);
    assert!(issues.iter().any(|v| v.issue == Issue::InvalidSource));
    assert!(
        issues
            .iter()
            .any(|v| v.op == Some(0) && v.issue == Issue::OperandSize)
    );
    assert!(
        issues
            .iter()
            .any(|v| v.op == Some(2) && v.issue == Issue::OperandCount)
    );

    let ir = function(ArchId::X86_64, vec![ret(); 65], vec![insn(ENTRY, 0..65)]);
    assert_eq!(validate(&ir)[0].issue, Issue::TooManyOps);
    let ir = function(ArchId::X86_64, vec![ret(); 64], vec![insn(ENTRY, 0..64)]);
    assert!(validate(&ir).is_empty());
}

#[test]
fn temporary_reads_respect_instruction_boundaries_and_initialized_bytes() {
    let t = |offset, size| Var::temp(offset, size);
    let mut ir = function(
        ArchId::X86_64,
        vec![
            Op::new(Opcode::Copy, Some(t(0, 4)), [Var::constant(3, 4)]),
            Op::new(Opcode::Copy, Some(t(4, 4)), [Var::constant(7, 4)]),
            Op::new(Opcode::Copy, Some(rax()), [t(0, 8)]),
        ],
        vec![insn(ENTRY, 0..3)],
    );
    assert!(validate(&ir).is_empty());
    ir.ops[1].out = Some(t(5, 4));
    assert_eq!(
        validate(&ir)[0].issue,
        Issue::UndefinedTemp { var: t(0, 8) }
    );
    ir.ops[1].out = Some(t(4, 4));
    ir.insns = vec![insn(ENTRY, 0..2), insn(ENTRY + 2, 2..3)];
    assert_eq!(
        validate(&ir)[0].issue,
        Issue::UndefinedTemp { var: t(0, 8) }
    );
}

#[test]
fn relative_targets_stay_within_their_instruction() {
    let back = Var::constant(u64::from((-1i32) as u32), 4);
    let mut ir = function(
        ArchId::X86_64,
        vec![
            Op::new(Opcode::Copy, Some(Var::temp(0, 1)), [Var::constant(1, 1)]),
            Op::new(
                Opcode::CBranch {
                    target: TargetKind::RelativeOp,
                },
                None,
                [back, Var::temp(0, 1)],
            ),
            ret(),
        ],
        vec![insn(ENTRY, 0..2), insn(ENTRY + 2, 2..3)],
    );
    assert!(validate(&ir).is_empty());
    ir.ops[1].inputs = [Var::constant(1, 4), Var::temp(0, 1)].into();
    assert_eq!(validate(&ir)[0].issue, Issue::InvalidBranchTarget);
    ir.ops[1] = Op::new(
        Opcode::Branch {
            target: TargetKind::Address,
        },
        None,
        [Var::constant(u64::MAX, 8)],
    );
    assert!(validate(&ir).is_empty());
}

#[test]
fn validates_vector_memory_and_lazy_flag_operand_shapes() {
    use aletheia_core::ir2::{Condition, FlagKind, LaneOperator, ShuffleId, ShufflePattern};
    let regs = ArchId::X86_64.registers();
    let reg = |name| Var::from_register(regs.by_name(name).unwrap());
    let vector = Var::temp(0, 16);
    let address = Var::constant(0x2000, 8);
    let flags = Var::temp(16, 8);
    let mut ir = function(
        ArchId::X86_64,
        vec![
            Op::new(Opcode::Load { space: RAM }, Some(vector), [address]),
            Op::new(
                Opcode::Lane {
                    op: LaneOperator::FloatAdd,
                    lane_bytes: 4,
                },
                Some(reg("xmm1")),
                [vector, reg("xmm0")],
            ),
            Op::new(
                Opcode::Shuffle {
                    pattern: ShuffleId(0),
                },
                Some(reg("xmm2")),
                [reg("xmm1")],
            ),
            Op::new(Opcode::Store { space: RAM }, None, [address, reg("xmm2")]),
            Op::new(
                Opcode::Flags {
                    kind: FlagKind::Add,
                    width: 8,
                },
                Some(flags),
                [reg("rax"), reg("rcx"), reg("rdx")],
            ),
            Op::new(
                Opcode::Cond {
                    cc: Condition::Equal,
                },
                Some(reg("al")),
                [flags],
            ),
        ],
        vec![insn(ENTRY, 0..6)],
    );
    ir.effects.shuffles.push(ShufflePattern {
        lane_bytes: 4,
        lanes: vec![3, 2, 1, 0],
    });
    assert!(validate(&ir).is_empty());
    let serialized = serde_json::to_vec(&ir).unwrap();
    assert_eq!(serde_json::from_slice::<Function>(&serialized).unwrap(), ir);
    ir.effects.shuffles[0].lanes[0] = 4;
    assert_eq!(validate(&ir)[0].issue, Issue::OperandSize);
    ir.effects.shuffles[0].lane_bytes = 0;
    assert_eq!(validate(&ir)[0].issue, Issue::InvalidShuffle { index: 0 });
}

#[test]
fn validates_memory_spaces_register_spans_and_effect_references() {
    let bad_ram = Var::new(Space::Ram(SpaceId(9)), 0x2000, 1);
    let unwritable = Var::constant(0, 1);
    let crossing = Var::new(Space::Register, rax().offset + 7, 2);
    let mut ir = function(
        ArchId::X86_64,
        vec![
            Op::new(Opcode::Copy, Some(Var::temp(0, 1)), [bad_ram]),
            Op::new(Opcode::Copy, Some(unwritable), [Var::constant(0, 1)]),
            Op::new(Opcode::Copy, Some(crossing), [Var::constant(1, 2)]),
            Op::new(Opcode::Intrinsic { id: IntrinsicId(1) }, None, []),
            Op::new(
                Opcode::Unknown {
                    clobbers: Some(ClobberSetId(0)),
                },
                None,
                [],
            ),
        ],
        vec![insn(ENTRY, 0..5)],
    );
    ir.effects.clobbers.push(ClobberSet {
        writes: vec![rax()],
        memory: MemoryEffect::Unknown,
        control: ControlEffect::Unknown,
    });
    let issues: Vec<_> = validate(&ir).into_iter().map(|v| v.issue).collect();
    assert_eq!(
        issues,
        [
            Issue::IllegalSpace { var: bad_ram },
            Issue::IllegalSpace { var: unwritable },
            Issue::InvalidVariable { var: crossing },
            Issue::BadEffectReference,
        ]
    );

    ir.arch = ArchId::X86_32;
    let boundary = Var::new(Space::Ram(RAM), u64::from(u32::MAX), 1);
    ir.ops = vec![Op::new(Opcode::Copy, Some(Var::temp(0, 1)), [boundary])];
    ir.insns[0].ops = 0..1;
    ir.effects = Effects::default();
    assert!(validate(&ir).is_empty());
    ir.ops[0].inputs = [Var {
        size: 2,
        ..boundary
    }]
    .into();
    assert!(matches!(
        validate(&ir)[0].issue,
        Issue::InvalidVariable { .. }
    ));
    assert_eq!(ir.arch.ram(RAM).unwrap().address_bytes, 4);
    assert_eq!(ir.arch.ram(RAM).unwrap().byte_order, ByteOrder::Little);
    assert!(ir.arch.ram(SpaceId(1)).is_none());
}

#[test]
fn register_alias_ranges_and_roles_are_canonical_on_all_three_architectures() {
    for arch in [ArchId::X86_64, ArchId::X86_32, ArchId::Aarch64] {
        let file = arch.registers();
        let mut names = HashSet::new();
        for reg in file.all() {
            assert!(names.insert(&reg.name));
            assert_eq!(file.by_name(&reg.name), Some(reg));
            assert_eq!(
                file.containing(reg.offset, reg.size).unwrap().id,
                reg.storage
            );
        }
        for role in [
            RegisterRole::StackPointer,
            RegisterRole::ProgramCounter,
            RegisterRole::Flags,
        ] {
            assert_eq!(
                file.all()
                    .iter()
                    .filter(|reg| reg.storage == reg.id && reg.role == role)
                    .count(),
                1
            );
        }
    }
    let x64 = ArchId::X86_64.registers();
    let rax = x64.by_name("rax").unwrap();
    let eax = x64.by_name("eax").unwrap();
    let ah = x64.by_name("ah").unwrap();
    let al = x64.by_name("al").unwrap();
    assert_eq!(
        (eax.offset, eax.size, eax.storage, eax.write),
        (rax.offset, 4, rax.id, AliasWrite::ZeroAbove)
    );
    assert!(x64.overlaps(eax.id, ah.id));
    assert!(!x64.overlaps(ah.id, al.id));
    let zmm = x64.by_name("zmm31").unwrap();
    assert_eq!(x64.by_name("xmm31").unwrap().storage, zmm.id);
    assert_eq!(zmm.size, 64);
    let x86 = ArchId::X86_32.registers();
    assert!(x86.by_name("rax").is_none());
    assert!(x86.by_name("spl").is_none());
    let arm = ArchId::Aarch64.registers();
    let x0 = arm.by_name("x0").unwrap();
    let w0 = arm.by_name("w0").unwrap();
    assert_eq!(
        (w0.storage, w0.size, w0.write),
        (x0.id, 4, AliasWrite::ZeroAbove)
    );
    assert_eq!(arm.by_name("wzr").unwrap().write, AliasWrite::Ignore);
    assert_eq!(arm.by_name("sp").unwrap().role, RegisterRole::StackPointer);
    assert_ne!(
        arm.by_name("sp").unwrap().offset,
        arm.by_name("xzr").unwrap().offset
    );
}
