//! Unsigned argument bounds on the single guarded path to an index evaluation.

use super::{IndexBound, IndexEvidence, IndexedArgument, State, private_slot};
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::flow::Layout;
use crate::ir::{
    Address, Alu, Condition, Extend, FlagEffects, Function, Gpr, Location, Operation, Register,
    RegisterPart, Value, Width, liveness,
};

pub(super) fn recover(
    function: &Function,
    before: &[Option<State>],
    arguments: &mut [IndexedArgument],
    cancel: Cancellation<'_>,
) -> Result<(), Cancelled> {
    let layout = Layout::new(function, cancel)?;
    if layout.overlapping {
        return Ok(());
    }
    for argument in arguments {
        if !argument.pointer_path.is_empty() {
            continue;
        }
        for access in &mut argument.accesses {
            cancel.check()?;
            access.bound = prove(&layout, before, access.index);
        }
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Index {
    Register(Gpr),
    Stack(i64),
}

impl Index {
    fn read(location: Location, stack_slot: impl FnOnce(Address) -> Option<i64>) -> Option<Self> {
        match location {
            Location::Register {
                register:
                    Register {
                        parent,
                        part: RegisterPart::Full64,
                    },
            } => Some(Self::Register(parent)),
            Location::Memory {
                address,
                width: Width::W64,
            } => stack_slot(address).map(Self::Stack),
            _ => None,
        }
    }
}

fn stack_qword(state: State, address: Address) -> Option<i64> {
    private_slot(state, address, Width::W64)
}

pub(super) fn prove(
    layout: &Layout<'_>,
    before: &[Option<State>],
    evidence: IndexEvidence,
) -> Option<IndexBound> {
    let guard = comparison(layout, evidence, |at, address| {
        stack_qword(before[at]?, address)
    })?;
    let state = before[guard.compare]?;
    let compare = layout.function.instructions[guard.compare].source;
    let argument = state
        .origins
        .entry_argument(guard.limit, compare, |address| stack_qword(state, address))?;
    Some(IndexBound {
        argument,
        compare,
        branch: layout.function.instructions[guard.branch].source,
    })
}

struct Guard {
    compare: usize,
    branch: usize,
    limit: Value,
}

/// Recover the full-width limit for an indexed read on the strict unsigned
/// edge. This variant requires the index to reach the guard in a register.
pub(crate) fn register_guard_limit(
    layout: &Layout<'_>,
    evidence: IndexEvidence,
) -> Option<(usize, Value)> {
    let guard = comparison(layout, evidence, |_, _| None)?;
    Some((guard.compare, guard.limit))
}

fn comparison(
    layout: &Layout<'_>,
    evidence: IndexEvidence,
    stack_slot: impl Fn(usize, Address) -> Option<i64>,
) -> Option<Guard> {
    const MAX_PREDECESSORS: usize = 16;
    let instructions = &layout.function.instructions;
    let mut at = layout.index(evidence.source.va)?;
    if instructions[at].source != evidence.source {
        return None;
    }
    let mut index = Index::Register(evidence.register);
    for _ in 0..MAX_PREDECESSORS {
        let &[previous] = layout.predecessors[at].as_slice() else {
            return None;
        };
        if !layout.has_incoming(at, &[previous]) {
            return None;
        }
        if matches!(instructions[previous].operation, Operation::Branch { .. }) {
            return guard(layout, previous, at, index, stack_slot);
        }
        let operation = &instructions[previous].operation;
        let effects = liveness::effects(operation);
        if !layout.falls_through(previous)
            || effects.untracked
            || effects.writes_memory
            || effects.defs.contains_gpr(Gpr::Rsp)
            || matches!(operation, Operation::Call { .. })
        {
            return None;
        }
        if let Index::Register(parent) = index
            && effects.defs.contains_gpr(parent)
        {
            let Operation::Move {
                destination:
                    Location::Register {
                        register:
                            Register {
                                part: RegisterPart::Full64,
                                ..
                            },
                    },
                source: Value::Read { location },
                extend: Extend::None,
            } = *operation
            else {
                return None;
            };
            index = Index::read(location, |address| stack_slot(previous, address))?;
        }
        at = previous;
    }
    None
}

fn guard(
    layout: &Layout<'_>,
    branch: usize,
    accepted: usize,
    index: Index,
    stack_slot: impl Fn(usize, Address) -> Option<i64>,
) -> Option<Guard> {
    let instructions = &layout.function.instructions;
    let compare = branch.checked_sub(1)?;
    if !layout.falls_through(compare) || !layout.has_incoming(branch, &[compare]) {
        return None;
    }
    let Operation::Compare {
        left,
        operator: Alu::Subtract,
        right,
        flags: FlagEffects::Arithmetic,
    } = instructions[compare].operation
    else {
        return None;
    };
    let Operation::Branch {
        condition,
        target_va,
        fallthrough_va,
    } = instructions[branch].operation
    else {
        return None;
    };
    let taken = target_va == layout.va(accepted);
    if target_va == fallthrough_va || (!taken && fallthrough_va != layout.va(accepted)) {
        return None;
    }
    let (tested, limit) = match (condition, taken) {
        (Condition::Below, true) | (Condition::AboveOrEqual, false) => (left, right),
        (Condition::Above, true) | (Condition::BelowOrEqual, false) => (right, left),
        _ => return None,
    };
    let Value::Read { location } = tested else {
        return None;
    };
    if Index::read(location, |address| stack_slot(compare, address))? != index
        || limit.width() != Width::W64
    {
        return None;
    }
    Some(Guard {
        compare,
        branch,
        limit,
    })
}
