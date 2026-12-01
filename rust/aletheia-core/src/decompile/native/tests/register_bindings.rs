use super::{ENTRY, lift_bytes, render_pair, replay_returning_bytes, seeded_machine};
use crate::cancellation::Cancellation;
use crate::decompile::ast::{
    FunctionAst, RegisterAccess, RegisterFlow, RegisterPhiInput, VarAnchor, VarId,
    VariableResolution, check,
};
use crate::ir::Gpr;

fn access(flow: &RegisterFlow, offset: u64, register: Gpr) -> &RegisterAccess {
    flow.accesses
        .iter()
        .find(|item| item.va == ENTRY + offset && item.register == register)
        .unwrap()
}

#[test]
fn merged_writes_and_the_join_read_share_one_recovered_variable() {
    let code = [
        0x85, 0xc9, 0x74, 7, // test ecx,ecx; je second assignment
        0xb8, 1, 0, 0, 0, 0xeb, 5, // first assignment; jmp join
        0xb8, 2, 0, 0, 0, // second assignment
        0x89, 0xc2, 0xc3, // join: mov edx,eax; ret
    ];
    let (_, view, _) = render_pair(&code);
    let ast = view.ast.as_ref().unwrap();
    let flow = ast.register_flow.as_ref().unwrap();
    let parameter = ast.signature.parameters[0];
    assert!(flow.inputs.iter().any(|input| {
        input.register == Gpr::Rcx
            && input.variable == parameter
            && input.parameter == Some(parameter)
    }));
    assert_eq!(access(flow, 0, Gpr::Rcx).read, Some(parameter));
    let joined = access(flow, 4, Gpr::Rax).write.unwrap();
    assert_eq!(access(flow, 11, Gpr::Rax).write, Some(joined));
    assert_eq!(access(flow, 16, Gpr::Rax).read, Some(joined));
    assert_eq!(access(flow, 18, Gpr::Rax).read, Some(joined));
    assert_eq!(
        ast.variables[joined.0 as usize].anchor,
        Some(VarAnchor::Register {
            gpr: Gpr::Rax,
            first_def_rva: 0x1004,
        }),
    );
    let (original, _) = lift_bytes(&code, &[ENTRY], Vec::new());
    let resolve = |anchor| {
        ast.resolve_variable(anchor, Some(&original), Cancellation::NEVER)
            .unwrap()
    };
    assert_eq!(
        resolve(VarAnchor::Argument { position: 1 }),
        VariableResolution::Exact(parameter)
    );
    assert_eq!(
        resolve(VarAnchor::Register {
            gpr: Gpr::Rax,
            first_def_rva: 0x1004
        }),
        VariableResolution::Exact(joined)
    );
    let second_write = VarAnchor::Register {
        gpr: Gpr::Rax,
        first_def_rva: 0x100b,
    };
    assert_eq!(
        resolve(second_write),
        VariableResolution::RecoveredDefinition(joined)
    );
    assert_eq!(
        ast.resolve_variable(second_write, None, Cancellation::NEVER)
            .unwrap(),
        VariableResolution::Missing
    );
    assert_eq!(
        resolve(VarAnchor::Register {
            gpr: Gpr::Rax,
            first_def_rva: 0x100c
        }),
        VariableResolution::Missing
    );
    let mut ambiguous = ast.clone();
    ambiguous
        .variables
        .push(ast.variables[joined.0 as usize].clone());
    assert_eq!(
        ambiguous
            .resolve_variable(
                ast.variables[joined.0 as usize].anchor.unwrap(),
                Some(&original),
                Cancellation::NEVER
            )
            .unwrap(),
        VariableResolution::Ambiguous
    );
    let join = flow
        .phis
        .iter()
        .find(|phi| phi.register == Gpr::Rax)
        .unwrap();
    assert_eq!(join.va, ENTRY + 16);
    assert_eq!(join.variable, joined);
    assert_eq!(
        join.inputs,
        [
            RegisterPhiInput {
                predecessor_va: Some(ENTRY + 9),
                variable: joined
            },
            RegisterPhiInput {
                predecessor_va: Some(ENTRY + 11),
                variable: joined
            },
        ],
    );
    replay_returning_bytes(&code, &view, seeded_machine);

    let mut json = serde_json::to_value(ast).unwrap();
    json.as_object_mut().unwrap().remove("register_flow");
    let older: FunctionAst = serde_json::from_value(json).unwrap();
    assert!(older.register_flow.is_none());
    assert!(check::validate(&older, None).is_empty());

    let mut invalid = ast.clone();
    invalid.register_flow.as_mut().unwrap().accesses[0].read = Some(VarId(u32::MAX));
    assert!(
        check::validate(&invalid, None).contains(&check::Violation::Dangling {
            from: None,
            target: check::Reference::Variable(VarId(u32::MAX)),
        })
    );
    let limits = check::Limits {
        max_nodes: ast.stmts.len() + ast.exprs.len(),
        ..check::Limits::default()
    };
    let violations = check::validate_with_limits(ast, None, limits, Cancellation::NEVER).unwrap();
    assert!(matches!(
        violations.as_slice(),
        [check::Violation::NodeLimit { .. }]
    ));
}

#[test]
fn interfering_loop_inputs_keep_their_edge_ids_and_partial_writes_keep_their_class() {
    let code = [
        0x89, 0xc8, 0x89, 0xd1, // mov eax,ecx; mov ecx,edx
        0x41, 0x89, 0xc0, // loop: mov r8d,eax
        0x66, 0x41, 0xb8, 1, 0, // mov r8w,1
        0x89, 0xc8, 0x44, 0x89, 0xc1, // mov eax,ecx; mov ecx,r8d
        0x41, 0xff, 0xc9, 0x75, 0xee, 0xc3, // dec r9d; jne loop; ret
    ];
    let (_, view, _) = render_pair(&code);
    let ast = view.ast.as_ref().unwrap();
    let flow = ast.register_flow.as_ref().unwrap();
    let join = flow
        .phis
        .iter()
        .find(|phi| phi.register == Gpr::Rax)
        .unwrap();
    assert_eq!(join.va, ENTRY + 4);
    assert_eq!(access(flow, 4, Gpr::Rax).read, Some(join.variable));
    let after_swap = access(flow, 12, Gpr::Rax).write.unwrap();
    assert_ne!(join.variable, after_swap);
    assert_eq!(
        join.inputs,
        [
            RegisterPhiInput {
                predecessor_va: Some(ENTRY + 2),
                variable: access(flow, 0, Gpr::Rax).write.unwrap(),
            },
            RegisterPhiInput {
                predecessor_va: Some(ENTRY + 20),
                variable: after_swap
            },
        ],
    );
    let wide = access(flow, 4, Gpr::R8).write.unwrap();
    let narrow = access(flow, 7, Gpr::R8);
    assert_eq!(narrow.read, Some(wide));
    assert_eq!(narrow.write, Some(wide));
    assert_eq!(access(flow, 14, Gpr::R8).read, Some(wide));
    assert!(check::validate(ast, None).is_empty());
    replay_returning_bytes(&code, &view, |seed| {
        let mut machine = seeded_machine(seed);
        machine.set_register(Gpr::R9, 1 + u64::from(seed % 8));
        machine
    });
}
