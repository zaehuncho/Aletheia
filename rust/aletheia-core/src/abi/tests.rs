use super::effects::{EffectDecoder, Flow, SpEffect};
use super::sp::{self, ProbeBasis, ProbeEvidence, SpValue, TraceError, UnknownReason};
use crate::arch::ArchId;
use crate::cancellation::Cancellation;
use crate::disasm::disassemble_linear;
use crate::pe::{X64FunctionRange, unwind};
use iced_x86::{OpAccess, Register};

const BASE: u64 = 0x1400_1000;

fn solve(bytes: &[u8], evidence: ProbeEvidence<'_>) -> sp::SpTrace {
    sp::trace(
        ArchId::X86_64,
        BASE,
        &disassemble_linear(bytes, BASE, 64),
        evidence,
        Cancellation::NEVER,
    )
    .unwrap()
}

#[test]
fn restores_frame_bases_across_sse_stack_accesses_and_alignment() {
    let bytes = [
        0x55, // push rbp
        0x48, 0x89, 0xe5, // mov rbp,rsp
        0x48, 0x83, 0xec, 0x28, // sub rsp,40
        0x48, 0x83, 0xe4, 0xe0, // and rsp,-32
        0x0f, 0x29, 0x44, 0x24, 0x10, // movaps [rsp+16],xmm0
        0xf3, 0x0f, 0x10, 0x4d, 0xfc, // movss xmm1,[rbp-4]
        0xc9, // leave
        0xc3, // ret
    ];
    let insns = disassemble_linear(&bytes, BASE, 64);
    let mut decoder = EffectDecoder::new(ArchId::X86_64).unwrap();
    let store = decoder.effect(&insns[4]).unwrap();
    assert!(store.reads.contains(Register::XMM0));
    assert!(store.reads.iter().any(|reg| reg == Register::ZMM0));
    assert_eq!(
        (store.stack[0].access, store.stack[0].bytes),
        (OpAccess::Write, 16)
    );
    let load = decoder.effect(&insns[5]).unwrap();
    assert!(load.writes.contains(Register::XMM1));
    assert_eq!(
        (load.stack[0].access, load.stack[0].bytes),
        (OpAccess::Read, 4)
    );

    let trace = solve(&bytes, ProbeEvidence::default());
    assert!(trace.diagnostics.is_empty());
    assert_eq!(trace.points[&BASE].after, SpValue::Exact(-8));
    assert_eq!(trace.points[&(BASE + 8)].before, SpValue::Exact(-48));
    assert_eq!(
        trace.points[&(BASE + 12)].accesses[0].position,
        SpValue::Aligned {
            origin: BASE + 8,
            below: -48,
            align: 32,
            offset: 16
        }
    );
    assert_eq!(
        trace.points[&(BASE + 17)].accesses[0].position,
        SpValue::Exact(-12)
    );
    assert_eq!(trace.points[&(BASE + 22)].after, SpValue::Exact(0));
    for [a, b, c] in [[0x48, 0x89, 0xec], [0x48, 0x8d, 0x65]] {
        let mut body = bytes[..22].to_vec();
        body.extend([a, b, c]);
        if b == 0x8d {
            body.push(0); // lea rsp,[rbp+0]
        }
        body.extend([0x5d, 0xc3]); // pop rbp; ret
        let trace = solve(&body, ProbeEvidence::default());
        assert_eq!(trace.points[&(BASE + 22)].after, SpValue::Exact(-8));
        assert_eq!(
            trace.points.last_key_value().unwrap().1.before,
            SpValue::Exact(0)
        );
    }
}

#[test]
fn requires_probe_evidence_and_no_edge_that_bypasses_the_size_definition() {
    let body = [
        0xb8, 0x00, 0x40, 0x00, 0x00, // mov eax,0x4000
        0xe8, 0x20, 0x00, 0x00, 0x00, // call probe outside the supplied body
        0x48, 0x29, 0xc4, // sub rsp,rax
        0x48, 0x81, 0xc4, 0x00, 0x40, 0x00, 0x00, // add rsp,0x4000
        0xc3,
    ];
    let target = BASE + 0x2a;
    let known = ProbeEvidence {
        targets: &[target],
        unwind: None,
    };
    let trace = solve(&body, known);
    assert_eq!(trace.points[&(BASE + 5)].after, SpValue::Exact(0));
    let allocation = &trace.points[&(BASE + 10)];
    assert_eq!(allocation.after, SpValue::Exact(-0x4000));
    assert_eq!(
        allocation.probe.unwrap(),
        sp::ProbeAllocation {
            target,
            bytes: 0x4000,
            basis: ProbeBasis::IdentifiedCallee
        }
    );
    assert_eq!(trace.points[&(BASE + 20)].before, SpValue::Exact(0));

    let mut unwind = unwind::Info {
        range: X64FunctionRange {
            start_rva: 0x1000,
            end_rva: 0x1015,
        },
        unwind_rva: 0x2000,
        prologue_size: 13,
        frame: None,
        handler_rva: None,
        handler_data_rva: None,
        handler_flags: 0,
        epilogs: Vec::new(),
        actions: vec![unwind::Action {
            end_offset: 13,
            operation: unwind::Operation::Allocate { bytes: 0x4000 },
        }],
    };
    let trace = solve(
        &body,
        ProbeEvidence {
            targets: &[],
            unwind: Some(&unwind),
        },
    );
    assert_eq!(
        trace.points[&(BASE + 10)].probe.unwrap().basis,
        ProbeBasis::UnwindAllocation
    );
    unwind.actions[0].operation = unwind::Operation::Allocate { bytes: 0x8000 };
    for evidence in [
        ProbeEvidence::default(),
        ProbeEvidence {
            targets: &[],
            unwind: Some(&unwind),
        },
    ] {
        let trace = solve(&body, evidence);
        assert_eq!(
            trace.points[&(BASE + 10)].after,
            SpValue::Unknown(UnknownReason::Pivot)
        );
        assert_eq!(trace.diagnostics[0].code, "sp.pivot");
    }

    let mut bypass = vec![0x75, 0x0a]; // jnz directly to sub
    bypass.extend(body);
    let trace = solve(
        &bypass,
        ProbeEvidence {
            targets: &[target + 2],
            unwind: None,
        },
    );
    assert_eq!(trace.points[&(BASE + 12)].probe, None);
}

#[test]
fn tracks_x86_return_purge_separately_from_return_address() {
    let bytes = [0x55, 0x89, 0xe5, 0x83, 0xec, 0x0c, 0xc9, 0xc2, 0x08, 0x00];
    let insns = disassemble_linear(&bytes, BASE, 32);
    let mut decoder = EffectDecoder::new(ArchId::X86_32).unwrap();
    let effect = decoder.effect(&insns[4]).unwrap();
    assert_eq!(
        effect.sp,
        SpEffect::Return {
            delta: 12,
            purge: 8
        }
    );
    assert_eq!(effect.flow, Flow::Stop);
    let trace = sp::trace(
        ArchId::X86_32,
        BASE,
        &insns,
        ProbeEvidence::default(),
        Cancellation::NEVER,
    )
    .unwrap();
    assert_eq!(trace.points[&(BASE + 6)].before, SpValue::Exact(-16));
    assert_eq!(trace.points[&(BASE + 7)].before, SpValue::Exact(0));
    assert_eq!(trace.points[&(BASE + 7)].after, SpValue::Exact(12));
    assert_eq!(trace.points[&(BASE + 7)].return_purge, Some(8));
}

#[test]
fn weakens_disagreeing_paths_and_recovers_an_independent_frame_base() {
    let bytes = [
        0x48, 0x89, 0xe5, // mov rbp,rsp
        0x75, 0x06, // jnz taken
        0x48, 0x83, 0xec, 0x08, // sub rsp,8
        0xeb, 0x01, // jmp join
        0x90, // taken: nop
        0x48, 0x89, 0xec, // join: mov rsp,rbp
        0xc3,
    ];
    let result = solve(&bytes, ProbeEvidence::default());
    assert_eq!(
        result.points[&(BASE + 12)].before,
        SpValue::Unknown(UnknownReason::JoinConflict)
    );
    assert_eq!(result.points[&(BASE + 12)].after, SpValue::Exact(0));
    assert_eq!(
        result.diagnostics,
        [sp::Diagnostic {
            code: "sp.join_conflict",
            at: BASE + 12,
            predecessors: Some([BASE + 9, BASE + 11]),
        }]
    );
    let loop_trace = solve(&[0x50, 0xeb, 0xfd], ProbeEvidence::default()); // push rax; jmp entry
    assert_eq!(
        loop_trace.points[&BASE].before,
        SpValue::Unknown(UnknownReason::JoinConflict)
    );
    assert_eq!(
        loop_trace.diagnostics[0].predecessors,
        Some([BASE, BASE + 1])
    );
}

#[test]
fn partial_register_writes_invalidate_aliases_and_bad_decoded_inputs_fail() {
    let bytes = [0x48, 0x89, 0xe5, 0x40, 0xb5, 0x10, 0x48, 0x89, 0xec, 0xc3];
    let result = solve(&bytes, ProbeEvidence::default());
    assert_eq!(
        result.points[&(BASE + 6)].after,
        SpValue::Unknown(UnknownReason::Pivot)
    );
    let mut insns = disassemble_linear(&bytes, BASE, 64);
    insns[0].size = 1;
    let err = sp::trace(
        ArchId::X86_64,
        BASE,
        &insns,
        ProbeEvidence::default(),
        Cancellation::NEVER,
    )
    .unwrap_err();
    assert!(matches!(err, TraceError::Decode(_)));
    let err = sp::trace(
        ArchId::X86_64,
        BASE,
        &[],
        ProbeEvidence::default(),
        Cancellation::new(&|| true),
    )
    .unwrap_err();
    assert!(matches!(err, TraceError::Cancelled(_)));
}

#[test]
fn exact_values_agree_with_legacy_frame_recovery() {
    let fixtures: &[&[u8]] = &[
        // The packed stack slot fixture in ir::frame tests.
        &[
            0x48, 0x83, 0xec, 0x28, 0xc5, 0xfe, 0x7f, 0x04, 0x24, 0xc5, 0xfe, 0x6f, 0x0c, 0x24,
            0x48, 0x83, 0xc4, 0x28, 0xc3,
        ],
        // The narrow-mask register and stack fixture in ir::frame tests.
        &[
            0x48, 0x83, 0xec, 0x28, 0xc5, 0xf9, 0x92, 0xd9, 0xc5, 0xf9, 0x91, 0x5c, 0x24, 0x10,
            0xc5, 0xf9, 0x90, 0x64, 0x24, 0x10, 0xc5, 0xf9, 0x93, 0xd4, 0x89, 0xd0, 0x48, 0x83,
            0xc4, 0x28, 0xc3,
        ],
        // A frame with a saved nonvolatile base through a direct call.
        &[
            0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x20, 0xe8, 0xff, 0x00, 0x00, 0x00, 0x48,
            0x89, 0xec, 0x5d, 0xc3,
        ],
    ];
    for bytes in fixtures {
        let decoded = disassemble_linear(bytes, BASE, 64);
        let function =
            crate::ir::lift_function(None, BASE, &decoded, vec![], Cancellation::NEVER).unwrap();
        let (_, stack) =
            crate::ir::frame::recover(&function, Ok(None), Cancellation::NEVER).unwrap();
        let result = solve(bytes, ProbeEvidence::default());
        assert!(!stack.is_empty() && stack.iter().all(|state| state.rsp.is_some()));
        for (insn, state) in function.instructions.iter().zip(stack) {
            assert_eq!(
                result.points[&insn.source.va].before.exact(),
                state.rsp,
                "{:#x}",
                insn.source.va
            );
        }
    }
}
