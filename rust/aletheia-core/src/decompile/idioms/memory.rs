//! Report Win64 byte loops with a proved access order and return value.

mod model;

use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::flow::Layout;
use crate::ir::{Condition, Instruction, Operation, Width};
use model::{
    ARG1, ARG2, ARG3, Access, Byte, Cell, Effect, Flags, INDEX, ONE, Run, State, ZERO, byte,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryLoopKind {
    ForwardByteCopy,
    ByteFill,
    NulLength,
    UnsignedByteCompare,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryAccessKind {
    Read,
    Write,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryAccess {
    pub va: u64,
    pub kind: MemoryAccessKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryLoop {
    pub kind: MemoryLoopKind,
    pub guard_va: u64,
    pub back_edge_va: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mismatch_va: Option<u64>,
    pub entry_accesses: Vec<MemoryAccess>,
    /// Dynamic order for one iteration, including the tested terminating byte.
    pub iteration_accesses: Vec<MemoryAccess>,
}

#[derive(Clone, Copy)]
struct Branch {
    at: usize,
    target: usize,
    condition: Condition,
}

struct Shape {
    guard: Branch,
    latch: Branch,
    mismatch: Option<Branch>,
}

impl Shape {
    fn find(layout: &Layout<'_>, cancel: Cancellation<'_>) -> Result<Option<Self>, Cancelled> {
        let ir = layout.function;
        let code = &ir.instructions;
        if layout.overlapping
            || !ir.jump_tables.is_empty()
            || !ir.indirect_targets.is_empty()
            || !ir.call_effects.is_empty()
            || !ir.shortcut_reads.is_empty()
            || ir.seh.is_some()
            || ir.cxx_eh.is_some()
            || code.first().map(|row| row.source.va) != Some(ir.entry_va)
            || !code
                .last()
                .is_some_and(|row| matches!(row.operation, Operation::Return { stack_adjust: 0 }))
        {
            return Ok(None);
        }
        let mut branches = Vec::with_capacity(3);
        for (at, row) in code.iter().enumerate() {
            cancel.check()?;
            match row.operation {
                Operation::Branch {
                    condition,
                    target_va,
                    fallthrough_va,
                } => {
                    let Some(target) = layout.index(target_va) else {
                        return Ok(None);
                    };
                    if branches.len() == 3
                        || target == at
                        || row.source.next_va() != Some(fallthrough_va)
                        || layout.index(fallthrough_va) != Some(at + 1)
                    {
                        return Ok(None);
                    }
                    branches.push(Branch {
                        at,
                        target,
                        condition,
                    });
                }
                Operation::Return { stack_adjust: 0 } => {}
                _ if !layout.falls_through(at) => return Ok(None),
                _ => {}
            }
        }
        let (guard, mismatch, latch) = match *branches.as_slice() {
            [guard, latch] => (guard, None, latch),
            [guard, mismatch, latch] => (guard, Some(mismatch), latch),
            _ => return Ok(None),
        };
        let head = latch.target;
        if guard.condition != Condition::Equal
            || guard.at >= head
            || head >= latch.at
            || guard.target <= latch.at
            || mismatch.is_some_and(|branch| {
                branch.condition != Condition::NotEqual
                    || branch.at < head
                    || branch.target <= latch.at
            })
        {
            return Ok(None);
        }
        Ok(Some(Self {
            guard,
            latch,
            mismatch,
        }))
    }
}

pub(crate) fn recognize(
    layout: &Layout<'_>,
    cancel: Cancellation<'_>,
) -> Result<Option<MemoryLoop>, Cancelled> {
    Ok(Shape::find(layout, cancel)?.and_then(|shape| prove(&layout.function.instructions, &shape)))
}

struct Iteration {
    body: Run,
    mismatch: Option<(State, Flags)>,
}

impl Iteration {
    fn run(code: &[Instruction], shape: &Shape, state: State) -> Option<Self> {
        let mut body = Run::new(state);
        let head = shape.latch.target;
        let latch = shape.latch.at;
        let mismatch = if let Some(branch) = shape.mismatch {
            body.execute(&code[head..branch.at])?;
            let mismatch = (body.state, body.flags?);
            let accesses = body.accesses.len();
            body.execute(&code[branch.at + 1..latch])?;
            if body.accesses.len() != accesses {
                return None;
            }
            Some(mismatch)
        } else {
            body.execute(&code[head..latch])?;
            None
        };
        Some(Self { body, mismatch })
    }
}

fn prove(code: &[Instruction], shape: &Shape) -> Option<MemoryLoop> {
    let (guard, latch) = (shape.guard, shape.latch);
    let mut entry = Run::new(State::entry());
    entry.execute(&code[..guard.at])?;
    let mut setup = Run::new(entry.state);
    setup.execute(&code[guard.at + 1..latch.target])?;
    if !setup.accesses.is_empty() {
        return None;
    }
    let first = Iteration::run(code, shape, setup.state)?;
    let (induction, next) = setup.state.induction(first.body.state);
    let iter = Iteration::run(code, shape, induction)?;
    if !iter.body.state.implies(next) {
        return None;
    }

    let exits = Exits::new(code, shape, entry.state, iter.body.state)?;
    let kind = if let Some((state, condition)) = iter.mismatch {
        compare(code, shape, &entry, &iter.body, &exits, state, condition)?
    } else if !entry.accesses.is_empty() {
        strlen(shape, &entry, &iter.body, &exits)?
    } else {
        counted(shape, &entry, &iter.body, &exits)?
    };
    Some(MemoryLoop {
        kind,
        guard_va: code[guard.at].source.va,
        back_edge_va: code[latch.at].source.va,
        mismatch_va: shape.mismatch.map(|branch| code[branch.at].source.va),
        entry_accesses: evidence(entry.accesses),
        iteration_accesses: evidence(iter.body.accesses),
    })
}

struct Exits {
    empty: State,
    done: State,
    ret: usize,
}

impl Exits {
    fn new(code: &[Instruction], shape: &Shape, empty: State, done: State) -> Option<Self> {
        let start = shape.latch.at + 1;
        let offset = code[start..].iter().position(return_row)?;
        let ret = start + offset;
        if shape.guard.target > ret || (shape.mismatch.is_none() && ret + 1 != code.len()) {
            return None;
        }
        Some(Self {
            empty: exit(&code[shape.guard.target..=ret], empty)?,
            done: exit(&code[start..=ret], done)?,
            ret,
        })
    }

    fn returns(&self, width: Width, empty: Cell, done: Cell) -> bool {
        self.empty.result(width) == Some(empty) && self.done.result(width) == Some(done)
    }
}

fn return_row(row: &Instruction) -> bool {
    matches!(row.operation, Operation::Return { stack_adjust: 0 })
}

fn exit(code: &[Instruction], state: State) -> Option<State> {
    let (ret, body) = code.split_last()?;
    if !return_row(ret) {
        return None;
    }
    let mut run = Run::new(state);
    run.execute(body)?;
    run.accesses.is_empty().then_some(run.state)
}

fn counted(shape: &Shape, entry: &Run, body: &Run, exits: &Exits) -> Option<MemoryLoopKind> {
    if !zero_test(entry.flags, Cell::Linear(ARG3), Width::W64)
        || !exits.returns(Width::W64, Cell::Linear(ARG1), Cell::Linear(ARG1))
    {
        return None;
    }
    let (dest, src) = (ARG1.plus(INDEX), ARG2.plus(INDEX));
    match body.accesses.as_slice() {
        [read, store]
            if read.address == src
                && read.effect == Effect::Read
                && store.address == dest
                && store.effect == Effect::Write(Byte::Memory(src))
                && shape.latch.condition == Condition::NotEqual
                && zero_test(
                    body.flags,
                    Cell::Linear(ARG3.minus(INDEX).minus(ONE)),
                    Width::W64,
                ) =>
        {
            Some(MemoryLoopKind::ForwardByteCopy)
        }
        [store]
            if store.address == dest
                && store.effect == Effect::Write(Byte::FillValue)
                && below_bound(shape, body.flags) =>
        {
            Some(MemoryLoopKind::ByteFill)
        }
        _ => None,
    }
}

fn strlen(shape: &Shape, entry: &Run, body: &Run, exits: &Exits) -> Option<MemoryLoopKind> {
    let [initial] = entry.accesses.as_slice() else {
        return None;
    };
    let [next] = body.accesses.as_slice() else {
        return None;
    };
    let cursor = ARG1.plus(INDEX).plus(ONE);
    (shape.latch.condition == Condition::NotEqual
        && initial.address == ARG1
        && initial.effect == Effect::Read
        && next.address == cursor
        && next.effect == Effect::Read
        && zero_test(entry.flags, byte(Byte::Memory(ARG1), Width::W8), Width::W8)
        && zero_test(body.flags, byte(Byte::Memory(cursor), Width::W8), Width::W8)
        && exits.returns(
            Width::W64,
            Cell::Linear(ZERO),
            Cell::Linear(INDEX.plus(ONE)),
        ))
    .then_some(MemoryLoopKind::NulLength)
}

fn compare(
    code: &[Instruction],
    shape: &Shape,
    entry: &Run,
    body: &Run,
    exits: &Exits,
    state: State,
    condition: Flags,
) -> Option<MemoryLoopKind> {
    let [first, second] = body.accesses.as_slice() else {
        return None;
    };
    let (left, right) = (ARG1.plus(INDEX), ARG2.plus(INDEX));
    if first.effect != Effect::Read
        || second.effect != Effect::Read
        || ([first.address, second.address] != [left, right]
            && [first.address, second.address] != [right, left])
        || !entry.accesses.is_empty()
        || !zero_test(entry.flags, Cell::Linear(ARG3), Width::W64)
        || !below_bound(shape, body.flags)
        || !exits.returns(Width::W32, Cell::Linear(ZERO), Cell::Linear(ZERO))
    {
        return None;
    }
    let (a, b) = (Byte::Memory(left), Byte::Memory(right));
    let cmp = |left, right| Flags::Compared {
        left: byte(left, Width::W32),
        right: byte(right, Width::W32),
        width: Width::W32,
    };
    if condition != cmp(a, b) && condition != cmp(b, a) {
        return None;
    }
    let branch = shape.mismatch?;
    (branch.target == exits.ret + 1
        && exit(&code[branch.target..], state)?.result(Width::W32) == Some(Cell::Difference(a, b)))
    .then_some(MemoryLoopKind::UnsignedByteCompare)
}

fn zero_test(flags: Option<Flags>, value: Cell, width: Width) -> bool {
    flags == Some(Flags::Zero { value, width })
        || flags
            == Some(Flags::Compared {
                left: value,
                right: Cell::Linear(ZERO),
                width,
            })
}

fn below_bound(shape: &Shape, flags: Option<Flags>) -> bool {
    shape.latch.condition == Condition::Below
        && flags
            == Some(Flags::Compared {
                left: Cell::Linear(INDEX.plus(ONE)),
                right: Cell::Linear(ARG3),
                width: Width::W64,
            })
}

fn evidence(accesses: Vec<Access>) -> Vec<MemoryAccess> {
    accesses
        .into_iter()
        .map(|access| MemoryAccess {
            va: access.va,
            kind: match access.effect {
                Effect::Read => MemoryAccessKind::Read,
                Effect::Write(_) => MemoryAccessKind::Write,
            },
        })
        .collect()
}
