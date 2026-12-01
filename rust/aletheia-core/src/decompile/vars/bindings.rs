//! Project the recovered register classes into AST variable IDs.

use super::{Column, DEFAULT_WORK, Diagnostic, Site, Use, recover_with_ssa};
use crate::cancellation::{Cancellation, Cancelled};
use crate::decompile::ast::{
    FunctionAst, RegisterAccess, RegisterFlow, RegisterInput, RegisterPhi, RegisterPhiInput,
    VarAnchor, VarId, Variable,
};
use crate::ir::flow::{Layout, Ssa};
use crate::ir::liveness::RegSet;
use crate::ir::{Gpr, Width, frame};
use std::collections::BTreeMap;

pub(in crate::decompile) struct Bindings {
    pub(in crate::decompile) variables: Vec<Variable>,
    pub(in crate::decompile) flow: RegisterFlow,
}

#[derive(Clone, Copy, Default)]
struct Class {
    used: bool,
    first_write: Option<usize>,
}

pub(in crate::decompile) fn collect(
    layout: &Layout<'_>,
    ssa: &Ssa,
    frame: &frame::Analysis,
    ast: &FunctionAst,
    tail_arguments: &BTreeMap<u64, RegSet>,
    cancel: Cancellation<'_>,
) -> Result<Option<Bindings>, Cancelled> {
    let recovered = recover_with_ssa(
        layout,
        ssa,
        ast.signature.integer_result.is_some(),
        tail_arguments,
        DEFAULT_WORK,
        cancel,
    )?;
    if recovered
        .diagnostics
        .iter()
        .any(|item| matches!(item, Diagnostic::Budget | Diagnostic::IncompleteFlow))
    {
        return Ok(None);
    }
    let mut classes = vec![Class::default(); recovered.definitions.len()];
    for definition in &recovered.definitions {
        cancel.check()?;
        if matches!(definition.column, Column::Register(_)) {
            let class = &mut classes[definition.class];
            class.used |= definition.site != Site::Entry || !definition.uses.is_empty();
            if let Site::Write(at) = definition.site {
                class.first_write = Some(class.first_write.map_or(at, |first| first.min(at)));
            }
        }
    }

    let mut parameters = [None; 16];
    if !frame.partial {
        for argument in &frame.arguments {
            if let Some(position) = argument.position.checked_sub(1) {
                parameters[argument.register as usize] =
                    ast.signature.parameters.get(usize::from(position)).copied();
            }
        }
    }

    let mut variables = Vec::new();
    let mut inputs = Vec::new();
    let mut ids = vec![None; classes.len()];
    for (root, class) in classes.into_iter().enumerate() {
        cancel.check()?;
        if !class.used {
            continue;
        }
        let definition = &recovered.definitions[root];
        let Column::Register(register) = definition.column else {
            unreachable!("only register classes are marked used")
        };
        let entry = definition.site == Site::Entry;
        let parameter = if entry {
            parameters[register as usize]
        } else {
            None
        };
        let variable = if let (Some(parameter), None) = (parameter, class.first_write) {
            parameter
        } else {
            let id = VarId((ast.variables.len() + variables.len()) as u32);
            let anchor = class
                .first_write
                .and_then(|at| layout.function.instructions[at].source.rva)
                .map(|first_def_rva| VarAnchor::Register {
                    gpr: register,
                    first_def_rva,
                });
            variables.push(Variable {
                name: format!("v{}", variables.len()),
                anchor,
                width: Some(Width::W64),
                ty: None,
            });
            id
        };
        ids[root] = Some(variable);
        if entry {
            inputs.push(RegisterInput {
                register,
                variable,
                parameter,
            });
        }
    }

    let mut accesses = BTreeMap::new();
    for definition in &recovered.definitions {
        cancel.check()?;
        let Column::Register(register) = definition.column else {
            continue;
        };
        let Some(variable) = ids[definition.class] else {
            continue;
        };
        if let Site::Write(at) = definition.site {
            access_at(&mut accesses, layout.va(at), register).write = Some(variable);
        }
        for usage in &definition.uses {
            cancel.check()?;
            if let Use::Instruction(at) = *usage {
                access_at(&mut accesses, layout.va(at), register).read = Some(variable);
            }
        }
    }

    let mut phis = Vec::new();
    for phi in &recovered.phis {
        cancel.check()?;
        let definition = &recovered.definitions[phi.definition];
        let (Column::Register(register), Site::Phi(at)) = (definition.column, definition.site)
        else {
            continue;
        };
        let variable = ids[definition.class].expect("the join defines a variable");
        let mut incoming = Vec::with_capacity(phi.incoming.len());
        for input in &phi.incoming {
            cancel.check()?;
            incoming.push(RegisterPhiInput {
                predecessor_va: input.predecessor.map(|predecessor| layout.va(predecessor)),
                variable: ids[recovered.definitions[input.definition].class]
                    .expect("the join uses its incoming variable"),
            });
        }
        phis.push(RegisterPhi {
            va: layout.va(at),
            register,
            variable,
            inputs: incoming,
        });
    }
    Ok(Some(Bindings {
        variables,
        flow: RegisterFlow {
            inputs,
            accesses: accesses.into_values().collect(),
            phis,
        },
    }))
}

fn access_at(
    accesses: &mut BTreeMap<(u64, u8), RegisterAccess>,
    va: u64,
    register: Gpr,
) -> &mut RegisterAccess {
    accesses
        .entry((va, register as u8))
        .or_insert(RegisterAccess {
            va,
            register,
            read: None,
            write: None,
        })
}
